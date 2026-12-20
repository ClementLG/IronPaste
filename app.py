# ironpaste/app.py

import hashlib
import hmac
import os
import re
import secrets
import threading
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse

from flask import Flask, Response, abort, jsonify, render_template, request
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_talisman import Talisman
from sqlalchemy import and_, delete, event, func, inspect, or_, text, update
from werkzeug.exceptions import SecurityError
from werkzeug.middleware.proxy_fix import ProxyFix

from config import config_by_name
from database import Paste, db, migrate

PASTE_ID_PATTERN = re.compile(r"\A[A-Za-z0-9_-]{8,32}\Z")

ALLOWED_LANGUAGES = frozenset(
    {
        "text",
        "auto",
        "python",
        "javascript",
        "typescript",
        "html",
        "css",
        "json",
        "bash",
        "sql",
        "c",
        "cpp",
        "go",
        "rust",
        "yaml",
        "markdown",
    }
)

_cleanup_lock = threading.Lock()
_quota_lock = threading.Lock()
_last_cleanup_ts = 0.0


def utcnow_naive() -> datetime:
    """Return current UTC time as a naive datetime for consistent DB comparison."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def hash_delete_token(token: str) -> str:
    """Compute SHA-256 hex digest of a deletion token."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def is_valid_paste_id(paste_id: str) -> bool:
    return bool(PASTE_ID_PATTERN.fullmatch(paste_id))


def _compute_asset_version(static_folder: str | None) -> str:
    """Compute a short content hash of static assets for automatic cache busting."""
    h = hashlib.sha256()
    if static_folder and os.path.isdir(static_folder):
        for root, _dirs, files in sorted(os.walk(static_folder)):
            for fname in sorted(files):
                fpath = os.path.join(root, fname)
                try:
                    with open(fpath, "rb") as f:
                        h.update(f.read())
                except OSError:
                    continue
    return h.hexdigest()[:10]


def purge_expired_pastes() -> int:
    """Delete all pastes whose expiration time has passed."""
    now = utcnow_naive()
    result = db.session.execute(delete(Paste).where(Paste.expires_at <= now))
    db.session.commit()
    return result.rowcount or 0


def maybe_purge_expired_pastes(interval_seconds: int) -> None:
    """Opportunistically purge expired pastes at most once per configured interval."""
    global _last_cleanup_ts
    if interval_seconds <= 0:
        return
    now_mono = time.monotonic()
    if now_mono - _last_cleanup_ts < interval_seconds:
        return
    if not _cleanup_lock.acquire(blocking=False):
        return
    try:
        now_mono = time.monotonic()
        if now_mono - _last_cleanup_ts >= interval_seconds:
            purge_expired_pastes()
            _last_cleanup_ts = now_mono
    except Exception:
        db.session.rollback()
    finally:
        _cleanup_lock.release()


def _wants_json_response() -> bool:
    if request.path.startswith("/api/") or request.path == "/create":
        return True
    best = request.accept_mimetypes.best_match(["application/json", "text/html"])
    return (
        best == "application/json"
        and request.accept_mimetypes[best] > request.accept_mimetypes["text/html"]
    )


def create_app(
    config_name: str | None = None,
    config_overrides: dict | None = None,
) -> Flask:
    """Create and configure an instance of the Flask application."""
    selected = config_name or os.getenv("FLASK_CONFIG") or "default"
    if selected not in config_by_name:
        raise ValueError(f"Unknown configuration name: {selected}")

    cfg_cls = config_by_name[selected]

    app = Flask(__name__)
    app.config.from_object(cfg_cls)

    if selected == "production" and not app.config.get("SECRET_KEY"):
        app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY")

    if config_overrides:
        app.config.update(config_overrides)

    # Always keep localhost/127.0.0.1 in TRUSTED_HOSTS when configured so local Docker healthchecks pass
    trusted_hosts = app.config.get("TRUSTED_HOSTS")
    if trusted_hosts:
        normalized = list(trusted_hosts)
        for local_host in ("127.0.0.1", "localhost"):
            if local_host not in normalized:
                normalized.append(local_host)
        app.config["TRUSTED_HOSTS"] = normalized

    if selected == "production":
        secret = app.config.get("SECRET_KEY")
        if not secret or len(secret) < 32:
            raise ValueError(
                "Production requires SECRET_KEY environment variable with at least 32 characters."
            )

    # Ensure instance folder exists for SQLite databases
    db_uri = app.config.get("SQLALCHEMY_DATABASE_URI", "")
    if db_uri.startswith("sqlite:///") and db_uri != "sqlite:///:memory:":
        db_file = db_uri.replace("sqlite:///", "", 1)
        db_dir = os.path.dirname(db_file)
        if db_dir:
            os.makedirs(db_dir, exist_ok=True)

    # Configure ProxyFix when deployed behind a reverse proxy
    proxy_count = app.config.get("TRUSTED_PROXY_COUNT", 0)
    if proxy_count > 0:
        app.wsgi_app = ProxyFix(
            app.wsgi_app,
            x_for=proxy_count,
            x_proto=proxy_count,
            x_host=proxy_count,
            x_prefix=proxy_count,
        )

    db.init_app(app)
    migrate.init_app(app, db)
    limiter = Limiter(key_func=get_remote_address, app=app)
    app.extensions["ironpaste_limiter"] = limiter

    asset_version = _compute_asset_version(app.static_folder)

    @app.context_processor
    def inject_asset_version():
        return {"asset_version": asset_version}

    # Enable SQLite WAL mode & busy timeout for file-backed SQLite databases
    if db_uri.startswith("sqlite:///") and db_uri != "sqlite:///:memory:":
        with app.app_context():
            @event.listens_for(db.engine, "connect")
            def _set_sqlite_pragma(dbapi_connection, _connection_record):
                cursor = dbapi_connection.cursor()
                cursor.execute("PRAGMA journal_mode=WAL")
                cursor.execute("PRAGMA busy_timeout=5000")
                cursor.close()

    # Strict self-hosted Content Security Policy (zero external origins, no data: URIs)
    csp = {
        "default-src": "'none'",
        "script-src": "'self'",
        "style-src": "'self'",
        "img-src": "'self'",
        "font-src": "'self'",
        "connect-src": "'self'",
        "form-action": "'self'",
        "frame-ancestors": "'none'",
        "base-uri": "'none'",
        "object-src": "'none'",
    }

    permissions_policy = {
        "accelerometer": "()",
        "camera": "()",
        "geolocation": "()",
        "gyroscope": "()",
        "magnetometer": "()",
        "microphone": "()",
        "payment": "()",
        "usb": "()",
        "interest-cohort": "()",
    }

    talisman = Talisman(
        app,
        force_https=app.config.get("FORCE_HTTPS", False),
        strict_transport_security=app.config.get("FORCE_HTTPS", False),
        content_security_policy=csp,
        referrer_policy="no-referrer",
        permissions_policy=permissions_policy,
        frame_options="DENY",
        session_cookie_secure=app.config.get("FORCE_HTTPS", False),
        session_cookie_http_only=True,
        session_cookie_samesite="Strict",
    )

    @app.before_request
    def enforce_same_origin_on_mutations():
        """
        Block cross-site CSRF on state-changing requests (including cross-site
        burn-after-reading attacks via simple HTML <form> or no-cors fetch),
        while still allowing legitimate non-browser API clients (curl/CLI).
        """
        if request.method not in ("POST", "PUT", "PATCH", "DELETE"):
            return None

        fetch_site = (request.headers.get("Sec-Fetch-Site") or "").strip().lower()
        if fetch_site and fetch_site not in ("same-origin", "none"):
            return jsonify({"error": "Cross-site requests are not allowed."}), 403

        origin = (request.headers.get("Origin") or "").strip()
        expected_origin = request.host_url.rstrip("/").lower()
        if origin:
            if origin.lower() != expected_origin:
                return jsonify({"error": "Cross-origin requests are not allowed."}), 403
        elif not fetch_site:
            # Fallback for legacy browsers / WebViews that send Referer without Origin/Sec-Fetch-Site
            referer = (request.headers.get("Referer") or "").strip()
            if referer:
                parsed = urlparse(referer)
                ref_origin = f"{parsed.scheme}://{parsed.netloc}".lower() if parsed.scheme and parsed.netloc else ""
                if ref_origin != expected_origin:
                    return jsonify({"error": "Cross-origin requests are not allowed."}), 403

        return None

    @app.after_request
    def add_privacy_headers(response: Response) -> Response:
        response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
        response.headers.setdefault("Cross-Origin-Embedder-Policy", "require-corp")
        response.headers.setdefault("Cross-Origin-Resource-Policy", "same-origin")
        response.headers.setdefault("X-Permitted-Cross-Domain-Policies", "none")

        if not request.path.startswith("/static/"):
            response.headers["X-Robots-Tag"] = "noindex, nofollow, noarchive"
            response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private"
            response.headers["Pragma"] = "no-cache"
        return response

    def generate_id() -> str:
        nbytes = app.config.get("PASTE_ID_BYTES", 12)
        for _ in range(10):
            paste_id = secrets.token_urlsafe(nbytes)
            if db.session.get(Paste, paste_id) is None:
                return paste_id
        raise RuntimeError("Failed to generate a unique paste ID.")

    def get_storage_usage() -> tuple[int, int]:
        """Return (paste_count, total_content_bytes)."""
        count, total_bytes = db.session.execute(
            db.select(func.count(Paste.id), func.coalesce(func.sum(Paste.content_size), 0))
        ).one()
        return int(count or 0), int(total_bytes or 0)

    def check_storage_quota(incoming_bytes: int) -> bool:
        """
        Verify global storage and paste-count quotas.
        Returns True if allowed, False if quota would be exceeded even after purging expired pastes.
        """
        max_storage_mb = app.config.get("MAX_TOTAL_STORAGE_MB", 0)
        max_paste_count = app.config.get("MAX_PASTE_COUNT", 0)
        if max_storage_mb <= 0 and max_paste_count <= 0:
            return True

        max_storage_bytes = max_storage_mb * 1024 * 1024 if max_storage_mb > 0 else 0

        def _exceeds(count: int, total_bytes: int) -> bool:
            if max_paste_count > 0 and count >= max_paste_count:
                return True
            if max_storage_bytes > 0 and (total_bytes + incoming_bytes) > max_storage_bytes:
                return True
            return False

        count, total_bytes = get_storage_usage()
        if not _exceeds(count, total_bytes):
            return True

        # Quota pressure: purge all expired pastes immediately and re-check once
        purge_expired_pastes()
        count, total_bytes = get_storage_usage()
        return not _exceeds(count, total_bytes)

    # --- Utility & Page Routes ---

    @app.route("/")
    def index():
        """Serves the main page for creating a new paste."""
        return render_template(
            "index.html",
            random_password_length=app.config.get("RANDOM_PASSWORD_LENGTH", 43),
            max_paste_size=app.config.get("MAX_PASTE_SIZE_BYTES", 1024 * 1024),
            min_expiration_seconds=app.config.get("MIN_EXPIRATION_SECONDS", 60),
            max_expiration_seconds=app.config.get("MAX_EXPIRATION_SECONDS", 30 * 24 * 3600),
        )

    @app.route("/about")
    def about():
        """Serves the about page."""
        return render_template("about.html")

    @app.route("/robots.txt")
    def robots_txt():
        return Response("User-agent: *\nDisallow: /\n", mimetype="text/plain")

    @app.route("/favicon.ico")
    def favicon_ico():
        return Response(status=204)

    @app.route("/health")
    @talisman(force_https=False)
    def health():
        return jsonify({"status": "ok"})

    # --- API Routes ---

    @app.route("/create", methods=["POST"])
    @app.route("/api/pastes", methods=["POST"])
    @limiter.limit(lambda: app.config.get("RATELIMIT_CREATE", "30 per hour;10 per minute"))
    def create_paste():
        """API endpoint to create a new paste."""
        maybe_purge_expired_pastes(app.config.get("CLEANUP_INTERVAL_SECONDS", 300))

        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify({"error": "Invalid JSON payload."}), 400

        content = data.get("content")
        if not isinstance(content, str) or not content.strip():
            return jsonify({"error": "Content must be a non-empty string."}), 400
        if "\x00" in content:
            return jsonify({"error": "Content must not contain NUL bytes."}), 400

        is_encrypted = data.get("isEncrypted", True)
        if not isinstance(is_encrypted, bool):
            return jsonify({"error": "isEncrypted must be a boolean."}), 400

        # Validate size (allow extra overhead for encrypted base64 envelope)
        content_bytes = len(content.encode("utf-8"))
        max_bytes = (
            app.config["MAX_ENCRYPTED_PAYLOAD_BYTES"]
            if is_encrypted
            else app.config["MAX_PASTE_SIZE_BYTES"]
        )
        if content_bytes > max_bytes:
            return jsonify({"error": "Content exceeds maximum allowed size."}), 413

        # Privacy: never persist language metadata for encrypted pastes
        if is_encrypted:
            language = None
        else:
            raw_lang = data.get("language", "text")
            if not isinstance(raw_lang, str) or raw_lang not in ALLOWED_LANGUAGES:
                return jsonify({"error": "Unsupported language selection."}), 400
            language = raw_lang

        # Validate maxReads
        max_reads = data.get("maxReads")
        if max_reads is not None:
            if isinstance(max_reads, bool) or not isinstance(max_reads, int):
                return jsonify({"error": "maxReads must be a positive integer."}), 400
            if max_reads < 1 or max_reads > app.config["MAX_READS_LIMIT"]:
                return (
                    jsonify(
                        {
                            "error": (
                                f"maxReads must be between 1 and {app.config['MAX_READS_LIMIT']}."
                            )
                        }
                    ),
                    400,
                )

        # Validate expiration (strictly required: 1 minute min, 30 days / 1 month max)
        expires_in = data.get("expiration")
        if expires_in is None or isinstance(expires_in, bool) or not isinstance(expires_in, int):
            return (
                jsonify(
                    {
                        "error": (
                            "Expiration is required and must be an integer number of seconds "
                            f"between {app.config['MIN_EXPIRATION_SECONDS']} and "
                            f"{app.config['MAX_EXPIRATION_SECONDS']}."
                        )
                    }
                ),
                400,
            )

        min_exp = app.config["MIN_EXPIRATION_SECONDS"]
        max_exp = app.config["MAX_EXPIRATION_SECONDS"]
        if expires_in < min_exp or expires_in > max_exp:
            return (
                jsonify(
                    {
                        "error": (
                            f"Expiration must be between {min_exp} seconds (1 minute) "
                            f"and {max_exp} seconds (30 days)."
                        )
                    }
                ),
                400,
            )
        expires_at = utcnow_naive() + timedelta(seconds=expires_in)

        delete_token = secrets.token_urlsafe(app.config.get("DELETE_TOKEN_BYTES", 32))

        with _quota_lock:
            if not check_storage_quota(content_bytes):
                return (
                    jsonify({"error": "Server storage quota reached. Please try again later."}),
                    507,
                )

            paste_id = generate_id()
            new_paste = Paste(
                id=paste_id,
                content=content,
                content_size=content_bytes,
                is_encrypted=is_encrypted,
                language=language,
                delete_token_hash=hash_delete_token(delete_token),
                expires_at=expires_at,
                max_reads=max_reads,
                read_count=0,
            )

            db.session.add(new_paste)
            db.session.commit()

        return (
            jsonify(
                {
                    "id": new_paste.id,
                    "delete_token": delete_token,
                    "max_reads": new_paste.max_reads,
                    "expires_in": expires_in,
                }
            ),
            201,
        )

    @app.route("/<paste_id>")
    @limiter.limit(lambda: app.config.get("RATELIMIT_VIEW", "120 per minute"))
    def view_paste_page(paste_id: str):
        """Serves the paste viewing shell without consuming reads."""
        if not is_valid_paste_id(paste_id):
            abort(404)

        paste = db.session.get(Paste, paste_id)
        if paste is None:
            abort(404)

        now = utcnow_naive()
        if (paste.expires_at is not None and paste.expires_at <= now) or (
            paste.max_reads is not None and paste.read_count >= paste.max_reads
        ):
            db.session.execute(delete(Paste).where(Paste.id == paste_id))
            db.session.commit()
            abort(404)

        will_burn = paste.max_reads is not None and (paste.read_count + 1 >= paste.max_reads)
        remaining_reads = (
            max(paste.max_reads - paste.read_count, 0) if paste.max_reads is not None else None
        )

        return render_template(
            "view.html",
            paste_id=paste_id,
            is_encrypted=paste.is_encrypted,
            will_burn=will_burn,
            max_reads=paste.max_reads,
            read_count=paste.read_count,
            remaining_reads=remaining_reads,
        )

    @app.route("/api/pastes/<paste_id>/read", methods=["POST"])
    @limiter.limit(lambda: app.config.get("RATELIMIT_READ", "120 per hour;30 per minute"))
    def read_paste_data(paste_id: str):
        """
        Atomically fetch paste payload and enforce expiration / read-count limits.

        Uses POST because reading can mutate state (increment read_count / burn paste),
        preventing accidental burns from browser prefetching or proxy retries.
        """
        if not is_valid_paste_id(paste_id):
            return jsonify({"error": "Paste not found or has expired."}), 404

        maybe_purge_expired_pastes(app.config.get("CLEANUP_INTERVAL_SECONDS", 300))

        now = utcnow_naive()

        # Fast lock-free path for pastes without read limits (avoids unnecessary DB writes
        # and prevents storing view-count metadata).
        paste = db.session.get(Paste, paste_id)
        if paste is None:
            return jsonify({"error": "Paste not found or has expired."}), 404

        if paste.expires_at is not None and paste.expires_at <= now:
            db.session.execute(
                delete(Paste).where(
                    Paste.id == paste_id,
                    Paste.expires_at.is_not(None),
                    Paste.expires_at <= now,
                )
            )
            db.session.commit()
            return jsonify({"error": "Paste not found or has expired."}), 404

        if paste.max_reads is None:
            return (
                jsonify(
                    {
                        "content": paste.content,
                        "is_encrypted": paste.is_encrypted,
                        "language": paste.language,
                        "burned": False,
                        "max_reads": None,
                        "read_count": None,
                        "remaining_reads": None,
                    }
                ),
                200,
            )

        # Limited-read / burn-after-reading path:
        # Release any read snapshot first, then run an atomic conditional UPDATE so
        # concurrent requests cannot read a paste more than `max_reads` times.
        db.session.rollback()

        res = db.session.execute(
            update(Paste)
            .where(
                Paste.id == paste_id,
                or_(Paste.expires_at.is_(None), Paste.expires_at > now),
                Paste.read_count < Paste.max_reads,
            )
            .values(read_count=Paste.read_count + 1)
        )

        if res.rowcount == 0:
            db.session.execute(
                delete(Paste).where(
                    Paste.id == paste_id,
                    or_(
                        and_(Paste.expires_at.is_not(None), Paste.expires_at <= now),
                        and_(Paste.max_reads.is_not(None), Paste.read_count >= Paste.max_reads),
                    ),
                )
            )
            db.session.commit()
            return jsonify({"error": "Paste not found or has expired."}), 404

        paste = db.session.get(Paste, paste_id)
        if paste is None:
            db.session.rollback()
            return jsonify({"error": "Paste not found or has expired."}), 404

        burned = paste.read_count >= paste.max_reads
        remaining_reads = max(paste.max_reads - paste.read_count, 0)

        payload = {
            "content": paste.content,
            "is_encrypted": paste.is_encrypted,
            "language": paste.language,
            "burned": burned,
            "max_reads": paste.max_reads,
            "read_count": paste.read_count,
            "remaining_reads": remaining_reads,
        }

        if burned:
            db.session.execute(delete(Paste).where(Paste.id == paste_id))

        db.session.commit()
        return jsonify(payload), 200

    @app.route("/api/delete/<paste_id>", methods=["DELETE"])
    @app.route("/api/pastes/<paste_id>", methods=["DELETE"])
    @limiter.limit(lambda: app.config.get("RATELIMIT_DELETE", "30 per hour;10 per minute"))
    def delete_paste(paste_id: str):
        """
        Authenticated paste deletion requiring the creator's delete token.
        Token must be provided via the `X-Delete-Token` header or JSON body `delete_token`.
        """
        if not is_valid_paste_id(paste_id):
            return jsonify({"error": "Paste not found."}), 404

        token = request.headers.get("X-Delete-Token")
        if not token:
            body = request.get_json(silent=True)
            if isinstance(body, dict) and isinstance(body.get("delete_token"), str):
                token = body["delete_token"]

        if not token or not isinstance(token, str):
            return jsonify({"error": "Missing deletion token."}), 403
        token = token.strip()
        if not token or len(token) > 256 or "\x00" in token:
            return jsonify({"error": "Invalid deletion token."}), 403

        paste = db.session.get(Paste, paste_id)
        if paste is None:
            return jsonify({"error": "Paste not found."}), 404

        candidate_hash = hash_delete_token(token)
        if not hmac.compare_digest(paste.delete_token_hash, candidate_hash):
            return jsonify({"error": "Invalid deletion token."}), 403

        db.session.execute(delete(Paste).where(Paste.id == paste_id))
        db.session.commit()

        return jsonify({"status": "success", "message": "Paste deleted successfully."}), 200

    # --- Error Handlers ---

    @app.errorhandler(400)
    def bad_request_error(error):
        if isinstance(error, SecurityError):
            if _wants_json_response():
                return jsonify({"error": "Invalid Host header."}), 400
            return Response("400 Bad Request: Untrusted Host.", status=400, mimetype="text/plain")
        if _wants_json_response():
            return jsonify({"error": "Bad request."}), 400
        return render_template("400.html"), 400

    @app.errorhandler(403)
    def forbidden_error(error):
        if _wants_json_response():
            return jsonify({"error": "Forbidden."}), 403
        return render_template("400.html"), 403

    @app.errorhandler(404)
    def not_found_error(error):
        if _wants_json_response():
            return jsonify({"error": "Not found."}), 404
        return render_template("404.html"), 404

    @app.errorhandler(405)
    def method_not_allowed_error(error):
        if _wants_json_response():
            return jsonify({"error": "Method not allowed."}), 405
        return render_template("400.html"), 405

    @app.errorhandler(413)
    def payload_too_large_error(error):
        if _wants_json_response():
            return jsonify({"error": "Payload exceeds maximum allowed size."}), 413
        return render_template("400.html"), 413

    @app.errorhandler(429)
    def rate_limit_error(error):
        if _wants_json_response():
            return jsonify({"error": "Too many requests. Please slow down."}), 429
        return render_template("400.html"), 429

    @app.errorhandler(500)
    def internal_error(error):
        db.session.rollback()
        if _wants_json_response():
            return jsonify({"error": "Internal server error."}), 500
        return render_template("500.html"), 500

    # --- CLI Commands ---

    @app.cli.command("init-db")
    def init_db_command():
        """Create the database tables and ensure schema is up to date."""
        ensure_schema()
        print("Initialized the database.")

    @app.cli.command("cleanup-expired")
    def cleanup_expired_command():
        """Delete all expired pastes from the database."""
        count = purge_expired_pastes()
        print(f"Purged {count} expired paste(s).")

    return app


def ensure_schema() -> None:
    """Create tables and apply lightweight additive schema upgrades on existing DBs."""
    db.create_all()
    inspector = inspect(db.engine)
    if "pastes" not in inspector.get_table_names():
        return
    columns = {col["name"] for col in inspector.get_columns("pastes")}
    if "content_size" not in columns:
        with db.engine.begin() as conn:
            conn.execute(
                text("ALTER TABLE pastes ADD COLUMN content_size INTEGER NOT NULL DEFAULT 0")
            )
            conn.execute(
                text("UPDATE pastes SET content_size = LENGTH(content) WHERE content_size = 0")
            )
    # Enforce bounded expiration on any legacy NULL rows
    default_exp = utcnow_naive() + timedelta(days=30)
    with db.engine.begin() as conn:
        conn.execute(
            text("UPDATE pastes SET expires_at = :exp WHERE expires_at IS NULL"),
            {"exp": default_exp},
        )


app = create_app()

if __name__ == "__main__":
    with app.app_context():
        ensure_schema()
    app.run()
