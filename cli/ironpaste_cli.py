#!/usr/bin/env python3
"""
IronPaste CLI — Zero-Knowledge End-to-End Encrypted Pastebin Client.

100% interoperable with the IronPaste web UI (Envelope v2: PBKDF2-HMAC-SHA512 +
AES-256-GCM + AAD header binding + 256-byte bucket size padding, plus v1
PBKDF2-HMAC-SHA256 backward-compatible decryption).

Security properties:
- All encryption & decryption happen locally before/after network I/O.
- URL fragments (#password) are stripped locally and never sent over HTTP.
- HTTPS is enforced by default for non-localhost servers.
- HTTP redirects are never followed on API calls (prevents token/payload leaks).
- Secrets can be generated automatically or entered via hidden prompt (getpass) /
  environment variables so they never appear in shell history or process listings.
"""

from __future__ import annotations

import argparse
import base64
import getpass
import json
import os
import re
import secrets
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

# ---------------------------------------------------------------------------
# Protocol Constants (strict parity with static/js/crypto.js & app.py)
# ---------------------------------------------------------------------------

CURRENT_VERSION = 2

KDF_PROFILES = {
    "standard": {
        "name": "PBKDF2-SHA512",
        "hash_cls": hashes.SHA512,
        "iterations": 600_000,
    },
    "high": {
        "name": "PBKDF2-SHA512",
        "hash_cls": hashes.SHA512,
        "iterations": 1_000_000,
    },
}

VERSION_KDF_MAP = {
    1: "PBKDF2-SHA256",
    2: "PBKDF2-SHA512",
}

SUPPORTED_KDFS = {
    "PBKDF2-SHA256": {"hash_cls": hashes.SHA256, "min_iter": 100_000, "salt_bytes": 16},
    "PBKDF2-SHA512": {"hash_cls": hashes.SHA512, "min_iter": 210_000, "salt_bytes": 32},
}

MAX_PBKDF2_ITERATIONS = 5_000_000
MAX_PASSWORD_LENGTH = 1024
DEFAULT_PASSWORD_LENGTH = 43  # 43 base64url chars = 258 bits (>= 128-bit post-quantum vs Grover)
IV_BYTES = 12
PAD_BLOCK_BYTES = 256

MAX_PASTE_SIZE_BYTES = 1 * 1024 * 1024  # 1 MiB plaintext
MIN_EXPIRATION_SECONDS = 60
MAX_EXPIRATION_SECONDS = 30 * 24 * 3600  # 30 days (1 month max)
MAX_READS_LIMIT = 10_000
MAX_RESPONSE_BYTES = 5 * 1024 * 1024
HTTP_TIMEOUT_SECONDS = 30

PASTE_ID_PATTERN = re.compile(r"\A[A-Za-z0-9_-]{8,32}\Z")
DELETE_TOKEN_PATTERN = re.compile(r"\A[A-Za-z0-9_-]{16,256}\Z")
CONTROL_CHARS_PATTERN = re.compile(r"[\x00-\x1f\x7f-\x9f]")
DURATION_PATTERN = re.compile(r"\A(\d+)\s*([smhd])?\Z", re.IGNORECASE)

PASSWORD_CHARSET = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_"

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

EXT_TO_LANGUAGE = {
    ".py": "python",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".html": "html",
    ".htm": "html",
    ".css": "css",
    ".json": "json",
    ".sh": "bash",
    ".bash": "bash",
    ".zsh": "bash",
    ".sql": "sql",
    ".c": "c",
    ".h": "c",
    ".cpp": "cpp",
    ".cc": "cpp",
    ".cxx": "cpp",
    ".hpp": "cpp",
    ".go": "go",
    ".rs": "rust",
    ".yml": "yaml",
    ".yaml": "yaml",
    ".md": "markdown",
    ".markdown": "markdown",
    ".txt": "text",
    ".log": "text",
}

LOCALHOST_NAMES = frozenset({"127.0.0.1", "localhost", "::1"})


class IronPasteError(Exception):
    """User-facing operational or security error."""


# ---------------------------------------------------------------------------
# Cryptography (exact parity with static/js/crypto.js)
# ---------------------------------------------------------------------------


def generate_password(length: int = DEFAULT_PASSWORD_LENGTH) -> str:
    """Generate a cryptographically strong, unbiased random password."""
    if length < 1 or length > MAX_PASSWORD_LENGTH:
        raise IronPasteError(f"Password length must be between 1 and {MAX_PASSWORD_LENGTH}.")
    return "".join(secrets.choice(PASSWORD_CHARSET) for _ in range(length))


def _pad_json_bytes(raw: bytes) -> bytes:
    rem = len(raw) % PAD_BLOCK_BYTES
    pad_len = 0 if rem == 0 else PAD_BLOCK_BYTES - rem
    if pad_len == 0:
        return raw
    return raw + (b" " * pad_len)


def _build_aad(version: int, kdf: str, iterations: int, salt_b64: str) -> bytes:
    return f"ironpaste|v={version}|kdf={kdf}|iter={iterations}|salt={salt_b64}".encode("utf-8")


def _derive_key(password: str, salt: bytes, iterations: int, hash_cls: Any) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hash_cls(),
        length=32,
        salt=salt,
        iterations=iterations,
    )
    return kdf.derive(password.encode("utf-8"))


def encrypt_payload(
    text: str,
    language: str,
    password: str,
    strength: str = "standard",
) -> str:
    """Encrypt text + language metadata into a v2 authenticated JSON envelope."""
    if not isinstance(password, str) or not password or len(password) > MAX_PASSWORD_LENGTH:
        raise IronPasteError(f"Password must be between 1 and {MAX_PASSWORD_LENGTH} characters.")
    if strength not in KDF_PROFILES:
        raise IronPasteError(f"Unsupported KDF strength: {strength!r}")

    profile = KDF_PROFILES[strength]
    kdf_spec = SUPPORTED_KDFS[profile["name"]]

    salt = secrets.token_bytes(kdf_spec["salt_bytes"])
    iv = secrets.token_bytes(IV_BYTES)
    salt_b64 = base64.b64encode(salt).decode("ascii")
    iv_b64 = base64.b64encode(iv).decode("ascii")

    key = _derive_key(password, salt, profile["iterations"], profile["hash_cls"])
    aad = _build_aad(CURRENT_VERSION, profile["name"], profile["iterations"], salt_b64)

    inner_json = json.dumps(
        {"text": text, "language": language or "text"},
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    padded = _pad_json_bytes(inner_json)

    ciphertext = AESGCM(key).encrypt(iv, padded, aad)

    return json.dumps(
        {
            "v": CURRENT_VERSION,
            "kdf": profile["name"],
            "iter": profile["iterations"],
            "salt": salt_b64,
            "iv": iv_b64,
            "ct": base64.b64encode(ciphertext).decode("ascii"),
        },
        separators=(",", ":"),
    )


def decrypt_payload(envelope_str: str, password: str) -> dict[str, str] | None:
    """Decrypt a v1 or v2 authenticated JSON envelope. Returns {'text', 'language'} or None."""
    if not isinstance(password, str) or not password or len(password) > MAX_PASSWORD_LENGTH:
        return None

    try:
        envelope = json.loads(envelope_str)
    except (ValueError, TypeError):
        return None

    if not isinstance(envelope, dict):
        return None

    version = envelope.get("v")
    kdf_name = envelope.get("kdf")
    iterations = envelope.get("iter")
    salt_b64 = envelope.get("salt")
    iv_b64 = envelope.get("iv")
    ct_b64 = envelope.get("ct")

    if (
        isinstance(version, bool)
        or version not in VERSION_KDF_MAP
        or kdf_name != VERSION_KDF_MAP[version]
        or isinstance(iterations, bool)
        or not isinstance(iterations, int)
        or not isinstance(salt_b64, str)
        or not isinstance(iv_b64, str)
        or not isinstance(ct_b64, str)
    ):
        return None

    kdf_spec = SUPPORTED_KDFS[kdf_name]
    if iterations < kdf_spec["min_iter"] or iterations > MAX_PBKDF2_ITERATIONS:
        return None

    try:
        salt = base64.b64decode(salt_b64, validate=True)
        iv = base64.b64decode(iv_b64, validate=True)
        ciphertext = base64.b64decode(ct_b64, validate=True)
    except (ValueError, TypeError):
        return None

    if len(salt) != kdf_spec["salt_bytes"] or len(iv) != IV_BYTES or len(ciphertext) < 16:
        return None

    try:
        key = _derive_key(password, salt, iterations, kdf_spec["hash_cls"])
        aad = _build_aad(version, kdf_name, iterations, salt_b64)
        plaintext_bytes = AESGCM(key).decrypt(iv, ciphertext, aad)
        parsed = json.loads(plaintext_bytes.decode("utf-8"))
    except (InvalidTag, ValueError, UnicodeDecodeError):
        return None

    if not isinstance(parsed, dict) or not isinstance(parsed.get("text"), str):
        return None

    lang = parsed.get("language")
    return {
        "text": parsed["text"],
        "language": lang if isinstance(lang, str) else "text",
    }


# ---------------------------------------------------------------------------
# Input Parsing & Transport Security
# ---------------------------------------------------------------------------


def parse_duration(spec: str) -> int:
    """Parse duration like '5m', '1h', '7d', '30d', or raw seconds within [60, 2592000]."""
    match = DURATION_PATTERN.fullmatch(spec.strip())
    if not match:
        raise IronPasteError(
            f"Invalid duration {spec!r}. Use e.g. 5m, 1h, 1d, 7d, 30d, or seconds."
        )
    amount = int(match.group(1))
    unit = (match.group(2) or "s").lower()
    multiplier = {"s": 1, "m": 60, "h": 3600, "d": 86400}[unit]
    seconds = amount * multiplier
    if seconds < MIN_EXPIRATION_SECONDS or seconds > MAX_EXPIRATION_SECONDS:
        raise IronPasteError(
            "Expiration must be between 1 minute (60s) and 30 days (2592000s)."
        )
    return seconds


def normalize_server_url(raw_url: str, allow_insecure_http: bool = False) -> str:
    """Validate server base URL and enforce HTTPS for non-localhost hosts."""
    if not raw_url or not raw_url.strip():
        raise IronPasteError(
            "Server URL is required. Pass --url or set the IRONPASTE_URL environment variable."
        )
    parsed = urllib.parse.urlparse(raw_url.strip())
    if parsed.scheme not in ("https", "http") or not parsed.netloc:
        raise IronPasteError(f"Invalid server URL: {raw_url!r}")
    if parsed.username or parsed.password:
        raise IronPasteError("Embedded credentials in server URL are not allowed.")

    hostname = (parsed.hostname or "").lower()
    if parsed.scheme == "http" and hostname not in LOCALHOST_NAMES and not allow_insecure_http:
        raise IronPasteError(
            "Refusing plain HTTP for a remote host. Use https:// (or pass --allow-insecure-http to override)."
        )

    base_path = parsed.path.rstrip("/")
    return f"{parsed.scheme}://{parsed.netloc}{base_path}"


def parse_paste_target(
    target: str,
    server_url: str | None,
    allow_insecure_http: bool = False,
) -> tuple[str, str, str | None]:
    """
    Parse either a full paste URL ('https://host/<id>#<password>') or a bare paste ID
    (combined with server_url). Returns (base_url, paste_id, fragment_password_or_None).
    """
    target = target.strip()
    if target.startswith(("https://", "http://")):
        parsed = urllib.parse.urlparse(target)
        base_url = normalize_server_url(
            f"{parsed.scheme}://{parsed.netloc}",
            allow_insecure_http=allow_insecure_http,
        )
        segments = [seg for seg in parsed.path.split("/") if seg]
        if not segments:
            raise IronPasteError("Paste URL does not contain a paste ID.")
        paste_id = segments[-1]
        if len(segments) > 1:
            prefix = "/" + "/".join(segments[:-1])
            base_url = f"{base_url}{prefix}"
        fragment = urllib.parse.unquote(parsed.fragment) if parsed.fragment else None
    else:
        base_url = normalize_server_url(server_url or "", allow_insecure_http=allow_insecure_http)
        if "#" in target:
            paste_id, raw_frag = target.split("#", 1)
            fragment = urllib.parse.unquote(raw_frag) if raw_frag else None
        else:
            paste_id = target
            fragment = None

    if not PASTE_ID_PATTERN.fullmatch(paste_id):
        raise IronPasteError(f"Invalid paste ID format: {paste_id!r}")
    return base_url, paste_id, fragment


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Never follow HTTP redirects automatically to avoid leaking tokens or payloads."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, f"Redirect blocked ({code})", headers, fp)


def _sanitize_terminal_text(text: str, max_len: int = 300) -> str:
    """Strip ANSI/control characters from untrusted server error text before printing."""
    cleaned = CONTROL_CHARS_PATTERN.sub(" ", text).strip()
    return cleaned[:max_len]


def _api_request(
    method: str,
    url: str,
    json_body: dict[str, Any] | None = None,
    extra_headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, Any]]:
    """Perform a hardened HTTP JSON request with TLS verification, no redirects, and bounded reads."""
    headers = {
        "Accept": "application/json",
        "User-Agent": "IronPaste-CLI/2.0",
        "X-Requested-With": "IronPaste-CLI",
    }
    data: bytes | None = None
    if json_body is not None:
        data = json.dumps(json_body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if extra_headers:
        headers.update(extra_headers)

    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    ssl_ctx = ssl.create_default_context()
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ssl_ctx),
        _NoRedirectHandler(),
    )

    try:
        with opener.open(req, timeout=HTTP_TIMEOUT_SECONDS) as resp:
            raw = resp.read(MAX_RESPONSE_BYTES + 1)
            if len(raw) > MAX_RESPONSE_BYTES:
                raise IronPasteError("Server response exceeded maximum allowed size.")
            payload = json.loads(raw.decode("utf-8")) if raw else {}
            return resp.status, payload
    except urllib.error.HTTPError as exc:
        raw = exc.read(65536) if exc.fp else b""
        err_msg = f"HTTP {exc.code}"
        try:
            body = json.loads(raw.decode("utf-8"))
            if isinstance(body, dict) and isinstance(body.get("error"), str):
                err_msg = f"HTTP {exc.code}: {_sanitize_terminal_text(body['error'])}"
        except Exception:
            if exc.reason:
                err_msg = f"HTTP {exc.code}: {_sanitize_terminal_text(str(exc.reason))}"
        raise IronPasteError(err_msg) from None
    except urllib.error.URLError as exc:
        raise IronPasteError(f"Network error: {exc.reason}") from None


def _write_output_file(path: Path, content: str, force: bool = False) -> None:
    """Write decrypted output safely with 0600 permissions (POSIX) and symlink protection."""
    if path.is_symlink():
        raise IronPasteError(f"Refusing to write to symlink: {str(path)!r}.")
    if path.exists() and not force:
        raise IronPasteError(
            f"Refusing to overwrite existing file {str(path)!r}. Pass --force to overwrite."
        )
    flags = os.O_WRONLY | os.O_CREAT | (os.O_TRUNC if force else os.O_EXCL)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(path), flags, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
            fh.write(content)
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


# ---------------------------------------------------------------------------
# Subcommand Handlers
# ---------------------------------------------------------------------------


def cmd_send(args: argparse.Namespace) -> int:
    base_url = normalize_server_url(
        args.url or os.environ.get("IRONPASTE_URL", ""),
        allow_insecure_http=args.allow_insecure_http,
    )
    expiration_seconds = parse_duration(args.expire)

    if args.reads is not None:
        if args.reads < 1 or args.reads > MAX_READS_LIMIT:
            raise IronPasteError(f"--reads must be between 1 and {MAX_READS_LIMIT}.")

    # Read content from file or stdin with strict memory bound
    detected_lang = "text"
    if args.file:
        src = Path(args.file)
        if not src.is_file():
            raise IronPasteError(f"File not found: {args.file}")
        if src.stat().st_size > MAX_PASTE_SIZE_BYTES:
            raise IronPasteError("File exceeds maximum paste size of 1 MiB.")
        with src.open("rb") as fh:
            raw_bytes = fh.read(MAX_PASTE_SIZE_BYTES + 1)
        if len(raw_bytes) > MAX_PASTE_SIZE_BYTES:
            raise IronPasteError("File exceeds maximum paste size of 1 MiB.")
        try:
            content = raw_bytes.decode("utf-8")
        except UnicodeDecodeError:
            raise IronPasteError("File is not valid UTF-8 text.") from None
        detected_lang = EXT_TO_LANGUAGE.get(src.suffix.lower(), "text")
    else:
        if sys.stdin.isatty():
            print("Enter paste content, then press Ctrl+D (Linux/macOS) or Ctrl+Z + Enter (Windows):", file=sys.stderr)
        content = sys.stdin.read(MAX_PASTE_SIZE_BYTES + 1)
        if len(content) > MAX_PASTE_SIZE_BYTES:
            raise IronPasteError("Input exceeds maximum paste size of 1 MiB.")

    if not content.strip():
        raise IronPasteError("Content cannot be empty.")
    if "\x00" in content:
        raise IronPasteError("Content must not contain NUL bytes.")
    if len(content.encode("utf-8")) > MAX_PASTE_SIZE_BYTES:
        raise IronPasteError("Content exceeds maximum paste size of 1 MiB.")

    language = args.language or detected_lang
    if language not in ALLOWED_LANGUAGES:
        raise IronPasteError(f"Unsupported language {language!r}.")

    # Determine encryption mode & password
    password: str | None = None
    is_encrypted = not args.no_encrypt
    if is_encrypted:
        if args.password_env:
            password = os.environ.get(args.password_env)
            if not password:
                raise IronPasteError(f"Environment variable {args.password_env!r} is empty or unset.")
        elif args.prompt_password:
            password = getpass.getpass("Encryption password: ")
            confirm = getpass.getpass("Confirm password: ")
            if password != confirm:
                raise IronPasteError("Passwords do not match.")
            if not password:
                raise IronPasteError("Password cannot be empty (use --no-encrypt for plain text).")
        else:
            password = generate_password()

        payload_content = encrypt_payload(content, language, password, strength=args.kdf)
        wire_language = None  # Never leak language metadata on encrypted pastes
    else:
        payload_content = content
        wire_language = language

    status, resp = _api_request(
        "POST",
        f"{base_url}/api/pastes",
        json_body={
            "content": payload_content,
            "expiration": expiration_seconds,
            "isEncrypted": is_encrypted,
            "maxReads": args.reads,
            "language": wire_language,
        },
    )
    if status != 201 or "id" not in resp or "delete_token" not in resp:
        raise IronPasteError("Unexpected response from server.")

    paste_id = resp["id"]
    delete_token = resp["delete_token"]
    if not isinstance(paste_id, str) or not PASTE_ID_PATTERN.fullmatch(paste_id):
        raise IronPasteError("Server returned an invalid paste ID.")
    if not isinstance(delete_token, str) or not DELETE_TOKEN_PATTERN.fullmatch(delete_token):
        raise IronPasteError("Server returned an invalid deletion token.")
    paste_url = f"{base_url}/{paste_id}"
    if is_encrypted and args.with_password and password:
        paste_url = f"{paste_url}#{urllib.parse.quote(password, safe='')}"

    if args.json:
        out: dict[str, Any] = {
            "id": paste_id,
            "url": paste_url,
            "delete_token": delete_token,
            "expires_in": expiration_seconds,
            "max_reads": args.reads,
            "encrypted": is_encrypted,
        }
        if is_encrypted and not args.with_password:
            out["password"] = password
        print(json.dumps(out, indent=2))
    else:
        print(f"URL:          {paste_url}")
        if is_encrypted and not args.with_password:
            print(f"Password:     {password}")
        print(f"Delete Token: {delete_token}")
    return 0


def cmd_get(args: argparse.Namespace) -> int:
    base_url, paste_id, fragment_pwd = parse_paste_target(
        args.target,
        args.url or os.environ.get("IRONPASTE_URL", ""),
        allow_insecure_http=args.allow_insecure_http,
    )

    _, data = _api_request("POST", f"{base_url}/api/pastes/{paste_id}/read")

    content = data.get("content")
    is_encrypted = bool(data.get("is_encrypted"))
    burned = bool(data.get("burned"))
    max_reads = data.get("max_reads")
    read_count = data.get("read_count")
    remaining = data.get("remaining_reads")

    if not isinstance(content, str):
        raise IronPasteError("Malformed paste response from server.")

    if burned:
        print(
            "[IronPaste] Notice: This paste has been permanently destroyed on the server.",
            file=sys.stderr,
        )
    elif isinstance(max_reads, int) and isinstance(remaining, int):
        print(
            f"[IronPaste] Read {read_count}/{max_reads} ({remaining} remaining).",
            file=sys.stderr,
        )

    if is_encrypted:
        if args.password_env:
            password = os.environ.get(args.password_env)
            if not password:
                raise IronPasteError(f"Environment variable {args.password_env!r} is empty or unset.")
            decrypted = decrypt_payload(content, password)
        elif fragment_pwd:
            decrypted = decrypt_payload(content, fragment_pwd)
        else:
            decrypted = None
            for attempt in range(3):
                password = getpass.getpass("Decryption password: ")
                decrypted = decrypt_payload(content, password)
                if decrypted is not None:
                    break
                if attempt < 2:
                    print("Incorrect password. Please try again.", file=sys.stderr)

        if decrypted is None:
            raise IronPasteError("Decryption failed: incorrect password or corrupted paste.")
        plaintext = decrypted["text"]
    else:
        plaintext = content

    if args.output:
        _write_output_file(Path(args.output), plaintext, force=args.force)
        print(f"[IronPaste] Saved to {args.output}", file=sys.stderr)
    else:
        sys.stdout.write(plaintext)
        if plaintext and not plaintext.endswith("\n") and sys.stdout.isatty():
            sys.stdout.write("\n")
    return 0


def cmd_delete(args: argparse.Namespace) -> int:
    base_url, paste_id, _ = parse_paste_target(
        args.target,
        args.url or os.environ.get("IRONPASTE_URL", ""),
        allow_insecure_http=args.allow_insecure_http,
    )

    token: str | None = None
    if args.token_env:
        token = os.environ.get(args.token_env)
        if not token:
            raise IronPasteError(f"Environment variable {args.token_env!r} is empty or unset.")
    elif args.token:
        token = args.token
    else:
        token = getpass.getpass("Deletion token: ")

    token = token.strip()
    if not token or len(token) > 256:
        raise IronPasteError("Invalid deletion token.")

    _api_request(
        "DELETE",
        f"{base_url}/api/pastes/{paste_id}",
        extra_headers={"X-Delete-Token": token},
    )
    print(f"Paste {paste_id} permanently deleted.")
    return 0


# ---------------------------------------------------------------------------
# Argument Parser
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ironpaste",
        description="Zero-knowledge end-to-end encrypted CLI client for IronPaste.",
    )
    parser.add_argument(
        "--url",
        help="IronPaste server base URL (or set IRONPASTE_URL environment variable).",
    )
    parser.add_argument(
        "--allow-insecure-http",
        action="store_true",
        help="Allow plain HTTP to non-localhost servers (NOT recommended).",
    )

    sub = parser.add_subparsers(dest="command", required=True)

    # send
    p_send = sub.add_parser("send", help="Encrypt locally and upload a new paste.")
    p_send.add_argument("file", nargs="?", help="File to upload (reads from stdin if omitted).")
    p_send.add_argument(
        "-e",
        "--expire",
        default="1d",
        help="Expiration duration: e.g. 5m, 1h, 1d, 7d, 30d (min 1m, max 30d; default: 1d).",
    )
    p_send.add_argument(
        "-r",
        "--reads",
        type=int,
        default=None,
        help="Maximum allowed reads (1 = burn after reading, up to 10000).",
    )
    p_send.add_argument(
        "-l",
        "--language",
        choices=sorted(ALLOWED_LANGUAGES),
        default=None,
        help="Syntax highlighting / format (auto-detected from file extension if omitted).",
    )
    p_send.add_argument(
        "--kdf",
        choices=("standard", "high"),
        default="standard",
        help="KDF strength: standard (600k SHA-512) or high (1M SHA-512).",
    )
    p_send.add_argument(
        "--prompt-password",
        action="store_true",
        help="Prompt interactively for a custom password instead of generating a 43-char key.",
    )
    p_send.add_argument(
        "--password-env",
        metavar="VAR",
        help="Read encryption password from the named environment variable.",
    )
    p_send.add_argument(
        "--with-password",
        action="store_true",
        help="Include #password fragment directly in the printed URL.",
    )
    p_send.add_argument(
        "--no-encrypt",
        action="store_true",
        help="Upload as an unencrypted public paste (NOT recommended for secrets).",
    )
    p_send.add_argument(
        "--json",
        action="store_true",
        help="Print creation result as JSON.",
    )
    p_send.set_defaults(func=cmd_send)

    # get
    p_get = sub.add_parser("get", help="Fetch and decrypt a paste locally.")
    p_get.add_argument(
        "target",
        help="Full paste URL (with or without #password fragment) or bare paste ID.",
    )
    p_get.add_argument(
        "--password-env",
        metavar="VAR",
        help="Read decryption password from the named environment variable.",
    )
    p_get.add_argument(
        "-o",
        "--output",
        help="Write decrypted plaintext to a file (0600 permissions on POSIX).",
    )
    p_get.add_argument(
        "--force",
        action="store_true",
        help="Allow overwriting an existing file when using --output.",
    )
    p_get.set_defaults(func=cmd_get)

    # delete
    p_del = sub.add_parser("delete", help="Delete a paste using its deletion token.")
    p_del.add_argument("target", help="Full paste URL or bare paste ID.")
    p_del.add_argument(
        "--token-env",
        metavar="VAR",
        help="Read deletion token from the named environment variable (avoids shell history).",
    )
    p_del.add_argument(
        "--token",
        help="Deletion token (prefer interactive prompt or --token-env to avoid shell history).",
    )
    p_del.set_defaults(func=cmd_delete)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except IronPasteError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nAborted.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
