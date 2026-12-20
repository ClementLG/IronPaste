# tests/test_security_and_api.py

import os
import tempfile
import threading
import unittest
from datetime import timedelta

from app import create_app, purge_expired_pastes, utcnow_naive
from config import ProductionConfig
from database import Paste, db


class IronPasteSecurityTestCase(unittest.TestCase):
    def setUp(self):
        self.app = create_app("testing")
        self.client = self.app.test_client()
        with self.app.app_context():
            db.create_all()

    def tearDown(self):
        with self.app.app_context():
            db.session.remove()
            db.drop_all()
            db.engine.dispose()

    # ------------------------------------------------------------------
    # Config & Startup Safety
    # ------------------------------------------------------------------

    def test_production_config_requires_strong_secret_key(self):
        old_key = os.environ.pop("SECRET_KEY", None)
        try:
            with self.assertRaises(ValueError):
                create_app("production")

            os.environ["SECRET_KEY"] = "too-short"
            with self.assertRaises(ValueError):
                create_app("production")
        finally:
            if old_key is not None:
                os.environ["SECRET_KEY"] = old_key
            else:
                os.environ.pop("SECRET_KEY", None)

    def test_dev_config_works_without_secret_key(self):
        old_key = os.environ.pop("SECRET_KEY", None)
        try:
            dev_app = create_app("development")
            self.assertTrue(dev_app.config["DEBUG"])
            self.assertFalse(dev_app.config["FORCE_HTTPS"])
        finally:
            if old_key is not None:
                os.environ["SECRET_KEY"] = old_key

    # ------------------------------------------------------------------
    # Security & Privacy Headers
    # ------------------------------------------------------------------

    def test_security_and_privacy_headers(self):
        resp = self.client.get("/")
        self.assertEqual(resp.status_code, 200)

        csp = resp.headers.get("Content-Security-Policy", "")
        self.assertIn("default-src 'none'", csp)
        self.assertIn("script-src 'self'", csp)
        self.assertIn("style-src 'self'", csp)
        self.assertIn("img-src 'self'", csp)
        self.assertNotIn("data:", csp)
        self.assertIn("frame-ancestors 'none'", csp)
        self.assertNotIn("cloudflare", csp)

        self.assertEqual(resp.headers.get("Referrer-Policy"), "no-referrer")
        self.assertIn("no-store", resp.headers.get("Cache-Control", ""))
        self.assertIn("noindex", resp.headers.get("X-Robots-Tag", ""))
        self.assertEqual(resp.headers.get("X-Frame-Options"), "DENY")
        self.assertEqual(resp.headers.get("Cross-Origin-Opener-Policy"), "same-origin")
        self.assertEqual(resp.headers.get("Cross-Origin-Embedder-Policy"), "require-corp")
        self.assertEqual(resp.headers.get("Cross-Origin-Resource-Policy"), "same-origin")
        self.assertEqual(resp.headers.get("X-Permitted-Cross-Domain-Policies"), "none")

        # Ensure zero external CDN references in rendered HTML
        html = resp.get_data(as_text=True)
        self.assertNotIn("cdnjs.cloudflare.com", html)
        self.assertNotIn("http://", html)

    def test_robots_txt_disallows_crawling(self):
        resp = self.client.get("/robots.txt")
        self.assertEqual(resp.status_code, 200)
        self.assertIn("Disallow: /", resp.get_data(as_text=True))

    def test_health_endpoint(self):
        resp = self.client.get("/health")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.get_json(), {"status": "ok"})

    # ------------------------------------------------------------------
    # Creation & Privacy Guarantees
    # ------------------------------------------------------------------

    def test_create_encrypted_paste_strips_language_metadata(self):
        resp = self.client.post(
            "/api/pastes",
            json={
                "content": '{"v":1,"kdf":"PBKDF2-SHA256","iter":600000,"salt":"a","iv":"b","ct":"c"}',
                "isEncrypted": True,
                "language": "python",
                "expiration": 3600,
            },
        )
        self.assertEqual(resp.status_code, 201)
        data = resp.get_json()
        self.assertIn("id", data)
        self.assertIn("delete_token", data)
        self.assertGreaterEqual(len(data["id"]), 12)
        self.assertGreaterEqual(len(data["delete_token"]), 32)

        # Verify DB does not store plaintext delete token or language for encrypted pastes
        with self.app.app_context():
            paste = db.session.get(Paste, data["id"])
            self.assertIsNotNone(paste)
            self.assertIsNone(paste.language)
            self.assertNotEqual(paste.delete_token_hash, data["delete_token"])
            self.assertEqual(len(paste.delete_token_hash), 64)

    def test_create_unencrypted_paste_preserves_allowed_language(self):
        resp = self.client.post(
            "/create",
            json={
                "content": "print('hello')",
                "isEncrypted": False,
                "language": "python",
                "expiration": 3600,
            },
        )
        self.assertEqual(resp.status_code, 201)
        paste_id = resp.get_json()["id"]

        read_resp = self.client.post(f"/api/pastes/{paste_id}/read")
        self.assertEqual(read_resp.status_code, 200)
        body = read_resp.get_json()
        self.assertEqual(body["content"], "print('hello')")
        self.assertEqual(body["language"], "python")
        self.assertFalse(body["is_encrypted"])

    # ------------------------------------------------------------------
    # Input Validation
    # ------------------------------------------------------------------

    def test_input_validation_rejects_malformed_payloads(self):
        bad_payloads = [
            None,
            {},
            {"content": "", "expiration": 3600},
            {"content": "   ", "expiration": 3600},
            {"content": 12345, "expiration": 3600},
            {"content": "ok", "isEncrypted": "yes", "expiration": 3600},
            {"content": "ok", "isEncrypted": False, "language": "invalid-lang", "expiration": 3600},
            {"content": "ok", "isEncrypted": True, "maxReads": 0, "expiration": 3600},
            {"content": "ok", "isEncrypted": True, "maxReads": -1, "expiration": 3600},
            {"content": "ok", "isEncrypted": True, "maxReads": True, "expiration": 3600},
            {"content": "ok", "isEncrypted": True, "maxReads": "1", "expiration": 3600},
            # Missing / eternal / out-of-bounds expiration strictly forbidden (anti-cheat)
            {"content": "ok", "isEncrypted": True},
            {"content": "ok", "isEncrypted": True, "expiration": None},
            {"content": "ok", "isEncrypted": True, "expiration": 0},
            {"content": "ok", "isEncrypted": True, "expiration": -10},
            {"content": "ok", "isEncrypted": True, "expiration": 59},
            {"content": "ok", "isEncrypted": True, "expiration": 30 * 24 * 3600 + 1},
            {"content": "ok", "isEncrypted": True, "expiration": 999999999999},
            {"content": "ok", "isEncrypted": True, "expiration": False},
        ]
        for payload in bad_payloads:
            resp = self.client.post("/api/pastes", json=payload)
            self.assertEqual(resp.status_code, 400, f"Expected 400 for {payload!r}")
            self.assertIn("error", resp.get_json())

    def test_expiration_boundaries_min_and_max_allowed(self):
        # 1 minute (60s) and 30 days (2,592,000s) must succeed
        for exp in (60, 30 * 24 * 3600):
            resp = self.client.post(
                "/api/pastes",
                json={"content": f"exp-{exp}", "isEncrypted": True, "expiration": exp},
            )
            self.assertEqual(resp.status_code, 201)
            self.assertEqual(resp.get_json()["expires_in"], exp)

    def test_oversized_paste_rejected_with_413(self):
        oversized = "a" * (1024 * 1024 + 10)
        resp = self.client.post(
            "/api/pastes",
            json={"content": oversized, "isEncrypted": False, "language": "text", "expiration": 3600},
        )
        self.assertEqual(resp.status_code, 413)

    # ------------------------------------------------------------------
    # Authenticated Deletion (Token Verification)
    # ------------------------------------------------------------------

    def test_delete_requires_valid_token(self):
        create_resp = self.client.post(
            "/api/pastes",
            json={"content": "secret", "isEncrypted": True, "expiration": 3600},
        )
        paste_id = create_resp.get_json()["id"]
        delete_token = create_resp.get_json()["delete_token"]

        # 1. Missing token -> 403
        r1 = self.client.delete(f"/api/pastes/{paste_id}")
        self.assertEqual(r1.status_code, 403)

        # 2. Wrong token -> 403
        r2 = self.client.delete(
            f"/api/pastes/{paste_id}",
            headers={"X-Delete-Token": "wrong-token"},
        )
        self.assertEqual(r2.status_code, 403)

        # Paste still exists
        with self.app.app_context():
            self.assertIsNotNone(db.session.get(Paste, paste_id))

        # 3. Correct token -> 200 & deleted
        r3 = self.client.delete(
            f"/api/pastes/{paste_id}",
            headers={"X-Delete-Token": delete_token},
        )
        self.assertEqual(r3.status_code, 200)

        # 4. Subsequent read -> 404
        r4 = self.client.post(f"/api/pastes/{paste_id}/read")
        self.assertEqual(r4.status_code, 404)

    # ------------------------------------------------------------------
    # Burn-After-Reading & Expiration Logic
    # ------------------------------------------------------------------

    def test_view_shell_does_not_burn_paste(self):
        create_resp = self.client.post(
            "/api/pastes",
            json={"content": "one-time-secret", "isEncrypted": True, "maxReads": 1, "expiration": 3600},
        )
        paste_id = create_resp.get_json()["id"]

        # Multiple GETs to the HTML page (e.g. link previews, bots) must NOT burn the paste
        for _ in range(3):
            page = self.client.get(f"/{paste_id}")
            self.assertEqual(page.status_code, 200)
            self.assertIn('data-will-burn="true"', page.get_data(as_text=True))

        # First POST read succeeds and marks burned=True
        first_read = self.client.post(f"/api/pastes/{paste_id}/read")
        self.assertEqual(first_read.status_code, 200)
        self.assertTrue(first_read.get_json()["burned"])
        self.assertEqual(first_read.get_json()["content"], "one-time-secret")

        # Second POST read returns 404
        second_read = self.client.post(f"/api/pastes/{paste_id}/read")
        self.assertEqual(second_read.status_code, 404)

        # HTML page now returns 404
        self.assertEqual(self.client.get(f"/{paste_id}").status_code, 404)

    def test_expired_paste_purged_and_unreadable(self):
        create_resp = self.client.post(
            "/api/pastes",
            json={"content": "expiring", "isEncrypted": True, "expiration": 3600},
        )
        paste_id = create_resp.get_json()["id"]

        # Force paste expiration into the past
        with self.app.app_context():
            paste = db.session.get(Paste, paste_id)
            paste.expires_at = utcnow_naive() - timedelta(seconds=5)
            db.session.commit()

        # Reading returns 404 and deletes it
        resp = self.client.post(f"/api/pastes/{paste_id}/read")
        self.assertEqual(resp.status_code, 404)

        with self.app.app_context():
            self.assertIsNone(db.session.get(Paste, paste_id))

    def test_purge_expired_pastes_helper(self):
        r1 = self.client.post(
            "/api/pastes",
            json={"content": "expired-one", "isEncrypted": True, "expiration": 3600},
        )
        r2 = self.client.post(
            "/api/pastes",
            json={"content": "valid-one", "isEncrypted": True, "expiration": 3600},
        )
        expired_id = r1.get_json()["id"]
        valid_id = r2.get_json()["id"]

        with self.app.app_context():
            p = db.session.get(Paste, expired_id)
            p.expires_at = utcnow_naive() - timedelta(minutes=1)
            db.session.commit()

            purged = purge_expired_pastes()
            self.assertEqual(purged, 1)
            self.assertIsNone(db.session.get(Paste, expired_id))
            self.assertIsNotNone(db.session.get(Paste, valid_id))

    # ------------------------------------------------------------------
    # Concurrent Burn-After-Reading Atomicity Test
    # ------------------------------------------------------------------

    def test_concurrent_burn_after_reading_only_succeeds_once(self):
        """Use a file-backed SQLite DB to verify concurrent threads cannot double-read."""
        with tempfile.TemporaryDirectory() as tmpdir:
            db_file = os.path.join(tmpdir, "concurrent.db")
            app = create_app(
                "testing",
                config_overrides={"SQLALCHEMY_DATABASE_URI": f"sqlite:///{db_file}"},
            )
            with app.app_context():
                db.create_all()

            client = app.test_client()
            create_resp = client.post(
                "/api/pastes",
                json={"content": "atomic-secret", "isEncrypted": True, "maxReads": 1, "expiration": 3600},
            )
            self.assertEqual(create_resp.status_code, 201)
            paste_id = create_resp.get_json()["id"]

            results = []
            barrier = threading.Barrier(6)

            def worker():
                c = app.test_client()
                barrier.wait()
                resp = c.post(f"/api/pastes/{paste_id}/read")
                results.append(resp.status_code)

            threads = [threading.Thread(target=worker) for _ in range(6)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()

            self.assertEqual(results.count(200), 1, f"Expected exactly one 200, got {results}")
            self.assertEqual(results.count(404), 5, f"Expected five 404s, got {results}")

            with app.app_context():
                db.session.remove()
                db.engine.dispose()

    # ------------------------------------------------------------------
    # Rate Limiting
    # ------------------------------------------------------------------

    def test_rate_limiting_enforced_when_enabled(self):
        rl_app = create_app(
            "testing",
            config_overrides={
                "RATELIMIT_ENABLED": True,
                "RATELIMIT_CREATE": "2 per minute",
            },
        )
        with rl_app.app_context():
            db.create_all()

        c = rl_app.test_client()
        r1 = c.post("/api/pastes", json={"content": "a", "isEncrypted": True, "expiration": 3600})
        r2 = c.post("/api/pastes", json={"content": "b", "isEncrypted": True, "expiration": 3600})
        r3 = c.post("/api/pastes", json={"content": "c", "isEncrypted": True, "expiration": 3600})

        self.assertEqual(r1.status_code, 201)
        self.assertEqual(r2.status_code, 201)
        self.assertEqual(r3.status_code, 429)
        self.assertIn("error", r3.get_json())

    def test_health_endpoint_not_redirected_under_force_https(self):
        prod_app = create_app(
            "production",
            config_overrides={
                "SECRET_KEY": "a" * 48,
                "FORCE_HTTPS": True,
                "SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:",
                "RATELIMIT_ENABLED": False,
            },
        )
        c = prod_app.test_client()
        # Regular HTTP request gets redirected to HTTPS
        root_resp = c.get("/")
        self.assertEqual(root_resp.status_code, 302)
        # /health stays 200 over HTTP for local Docker healthcheck
        health_resp = c.get("/health")
        self.assertEqual(health_resp.status_code, 200)
        self.assertEqual(health_resp.get_json(), {"status": "ok"})

    def test_method_not_allowed_returns_json_on_api(self):
        resp = self.client.get("/api/pastes/abcdefgh1234/read")
        self.assertEqual(resp.status_code, 405)
        self.assertIn("error", resp.get_json())

    def test_unlimited_paste_does_not_track_read_count(self):
        r = self.client.post(
            "/api/pastes",
            json={"content": "public-text", "isEncrypted": False, "language": "text", "expiration": 3600},
        )
        paste_id = r.get_json()["id"]

        for _ in range(3):
            read_r = self.client.post(f"/api/pastes/{paste_id}/read")
            self.assertEqual(read_r.status_code, 200)
            self.assertFalse(read_r.get_json()["burned"])
            self.assertIsNone(read_r.get_json()["remaining_reads"])

        with self.app.app_context():
            paste = db.session.get(Paste, paste_id)
            self.assertEqual(paste.read_count, 0)

    def test_multi_read_paste_lifecycle(self):
        r = self.client.post(
            "/api/pastes",
            json={"content": "two-reads", "isEncrypted": True, "maxReads": 2, "expiration": 3600},
        )
        paste_id = r.get_json()["id"]

        # Before read 1: will_burn is false
        p1 = self.client.get(f"/{paste_id}")
        self.assertIn('data-will-burn="false"', p1.get_data(as_text=True))

        # Read 1: remaining_reads = 1, not burned
        r1 = self.client.post(f"/api/pastes/{paste_id}/read")
        self.assertEqual(r1.status_code, 200)
        b1 = r1.get_json()
        self.assertFalse(b1["burned"])
        self.assertEqual(b1["max_reads"], 2)
        self.assertEqual(b1["read_count"], 1)
        self.assertEqual(b1["remaining_reads"], 1)

        # Before read 2: will_burn is now true
        p2 = self.client.get(f"/{paste_id}")
        self.assertIn('data-will-burn="true"', p2.get_data(as_text=True))
        self.assertIn("2 of 2", p2.get_data(as_text=True))

        # Read 2: burned = True, remaining_reads = 0
        r2 = self.client.post(f"/api/pastes/{paste_id}/read")
        self.assertEqual(r2.status_code, 200)
        b2 = r2.get_json()
        self.assertTrue(b2["burned"])
        self.assertEqual(b2["max_reads"], 2)
        self.assertEqual(b2["read_count"], 2)
        self.assertEqual(b2["remaining_reads"], 0)

        # Read 3: gone
        r3 = self.client.post(f"/api/pastes/{paste_id}/read")
        self.assertEqual(r3.status_code, 404)

    def test_whitespace_delete_token_rejected(self):
        r = self.client.post("/api/pastes", json={"content": "abc", "isEncrypted": True, "expiration": 3600})
        paste_id = r.get_json()["id"]
        del_r = self.client.delete(
            f"/api/pastes/{paste_id}",
            headers={"X-Delete-Token": "   "},
        )
        self.assertEqual(del_r.status_code, 403)

    def test_concurrent_deletes_never_raise_500(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            db_file = os.path.join(tmpdir, "concurrent_del.db")
            app = create_app(
                "testing",
                config_overrides={"SQLALCHEMY_DATABASE_URI": f"sqlite:///{db_file}"},
            )
            with app.app_context():
                db.create_all()

            client = app.test_client()
            r = client.post("/api/pastes", json={"content": "del-me", "isEncrypted": True, "expiration": 3600})
            paste_id = r.get_json()["id"]
            token = r.get_json()["delete_token"]

            statuses = []
            barrier = threading.Barrier(4)

            def worker():
                c = app.test_client()
                barrier.wait()
                resp = c.delete(f"/api/pastes/{paste_id}", headers={"X-Delete-Token": token})
                statuses.append(resp.status_code)

            threads = [threading.Thread(target=worker) for _ in range(4)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()

            for st in statuses:
                self.assertIn(st, (200, 404), f"Unexpected status in concurrent delete: {statuses}")
            self.assertGreaterEqual(statuses.count(200), 1)

            with app.app_context():
                db.session.remove()
                db.engine.dispose()

    def test_large_encrypted_payload_overhead_accepted(self):
        # 2 MiB base64-like encrypted envelope (e.g. 1 MiB plaintext with heavy JSON escaping)
        big_ciphertext = "A" * (2 * 1024 * 1024)
        resp = self.client.post(
            "/api/pastes",
            json={"content": big_ciphertext, "isEncrypted": True, "expiration": 3600},
        )
        self.assertEqual(resp.status_code, 201)

    def test_static_assets_and_pages_render_cleanly(self):
        for path in [
            "/",
            "/about",
            "/static/css/style.css",
            "/static/js/crypto.js",
            "/static/js/highlight.js",
            "/static/js/markdown.js",
            "/static/js/qrcode.js",
            "/static/js/main.js",
            "/static/js/theme.js",
            "/static/favicon.svg",
        ]:
            with self.client.get(path) as resp:
                self.assertEqual(resp.status_code, 200, f"Failed to fetch {path}")

        not_found = self.client.get("/nonexistentpaste12345")
        self.assertEqual(not_found.status_code, 404)
        self.assertIn("404", not_found.get_data(as_text=True))

    def test_cli_commands(self):
        runner = self.app.test_cli_runner()
        res_init = runner.invoke(args=["init-db"])
        self.assertEqual(res_init.exit_code, 0)
        res_cleanup = runner.invoke(args=["cleanup-expired"])
        self.assertEqual(res_cleanup.exit_code, 0)
        self.assertIn("Purged 0 expired paste(s).", res_cleanup.output)

    def test_init_db_upgrades_legacy_table_missing_content_size(self):
        from sqlalchemy import inspect as sa_inspect, text as sa_text

        with tempfile.TemporaryDirectory() as tmpdir:
            db_file = os.path.join(tmpdir, "legacy.db")
            legacy_app = create_app(
                "testing",
                config_overrides={"SQLALCHEMY_DATABASE_URI": f"sqlite:///{db_file}"},
            )
            with legacy_app.app_context():
                # Create an older schema without `content_size`
                with db.engine.begin() as conn:
                    conn.execute(
                        sa_text(
                            "CREATE TABLE pastes ("
                            "id VARCHAR(32) PRIMARY KEY, "
                            "content TEXT NOT NULL, "
                            "is_encrypted BOOLEAN NOT NULL, "
                            "language VARCHAR(32), "
                            "delete_token_hash VARCHAR(64) NOT NULL, "
                            "expires_at DATETIME NOT NULL, "
                            "max_reads INTEGER, "
                            "read_count INTEGER NOT NULL DEFAULT 0)"
                        )
                    )
                    conn.execute(
                        sa_text(
                            "INSERT INTO pastes (id, content, is_encrypted, delete_token_hash, expires_at, read_count) "
                            "VALUES ('legacy123456', 'hello-legacy', 1, '0000000000000000000000000000000000000000000000000000000000000000', '2099-01-01 00:00:00', 0)"
                        )
                    )

            res = legacy_app.test_cli_runner().invoke(args=["init-db"])
            self.assertEqual(res.exit_code, 0)

            with legacy_app.app_context():
                cols = {c["name"] for c in sa_inspect(db.engine).get_columns("pastes")}
                self.assertIn("content_size", cols)
                p = db.session.get(Paste, "legacy123456")
                self.assertEqual(p.content_size, len("hello-legacy"))

            # Creating a new paste now succeeds cleanly
            c = legacy_app.test_client()
            r = c.post("/api/pastes", json={"content": "new-paste", "isEncrypted": True, "expiration": 3600})
            self.assertEqual(r.status_code, 201)

            with legacy_app.app_context():
                db.session.remove()
                db.engine.dispose()

    # ------------------------------------------------------------------
    # Global Storage Quotas (Anti-Disk-Exhaustion DoS)
    # ------------------------------------------------------------------

    def test_paste_count_quota_returns_507_and_purges_expired_first(self):
        q_app = create_app(
            "testing",
            config_overrides={
                "MAX_PASTE_COUNT": 2,
                "MAX_TOTAL_STORAGE_MB": 0,
            },
        )
        with q_app.app_context():
            db.create_all()

        c = q_app.test_client()
        r1 = c.post("/api/pastes", json={"content": "p1", "isEncrypted": True, "expiration": 3600})
        r2 = c.post("/api/pastes", json={"content": "p2", "isEncrypted": True, "expiration": 3600})
        self.assertEqual(r1.status_code, 201)
        self.assertEqual(r2.status_code, 201)

        # Third paste exceeds MAX_PASTE_COUNT -> 507
        r3 = c.post("/api/pastes", json={"content": "p3", "isEncrypted": True, "expiration": 3600})
        self.assertEqual(r3.status_code, 507)
        self.assertIn("error", r3.get_json())

        # Expire p1 -> next creation auto-purges expired pastes and succeeds!
        p1_id = r1.get_json()["id"]
        with q_app.app_context():
            p1 = db.session.get(Paste, p1_id)
            p1.expires_at = utcnow_naive() - timedelta(seconds=10)
            db.session.commit()

        r4 = c.post("/api/pastes", json={"content": "p4", "isEncrypted": True, "expiration": 3600})
        self.assertEqual(r4.status_code, 201)

        with q_app.app_context():
            db.session.remove()
            db.engine.dispose()

    def test_total_storage_mb_quota_enforced(self):
        q_app = create_app(
            "testing",
            config_overrides={
                "MAX_PASTE_COUNT": 0,
                "MAX_TOTAL_STORAGE_MB": 1,  # 1 MiB total storage quota
            },
        )
        with q_app.app_context():
            db.create_all()

        c = q_app.test_client()
        chunk_600k = "x" * (600 * 1024)
        r1 = c.post(
            "/api/pastes",
            json={"content": chunk_600k, "isEncrypted": False, "language": "text", "expiration": 3600},
        )
        self.assertEqual(r1.status_code, 201)

        # Second 600 KiB paste would push total to 1.2 MiB > 1 MiB -> 507
        r2 = c.post(
            "/api/pastes",
            json={"content": chunk_600k, "isEncrypted": False, "language": "text", "expiration": 3600},
        )
        self.assertEqual(r2.status_code, 507)

        # Smaller 200 KiB paste still fits within 1 MiB -> 201
        chunk_200k = "y" * (200 * 1024)
        r3 = c.post(
            "/api/pastes",
            json={"content": chunk_200k, "isEncrypted": False, "language": "text", "expiration": 3600},
        )
        self.assertEqual(r3.status_code, 201)

        with q_app.app_context():
            db.session.remove()
            db.engine.dispose()

    def test_index_has_no_never_option_and_about_mentions_post_quantum(self):
        idx_html = self.client.get("/").get_data(as_text=True)
        self.assertNotIn(">Never<", idx_html)
        self.assertIn('id="custom-expiration-value"', idx_html)
        self.assertIn("0 B / 1024 KiB", idx_html)
        self.assertIn("?v=", idx_html)

        about_html = self.client.get("/about").get_data(as_text=True)
        self.assertIn("Post-Quantum", about_html)
        self.assertIn("NIST", about_html)
        self.assertIn("ANSSI", about_html)

    def test_csrf_cross_site_burn_blocked(self):
        cr = self.client.post(
            "/api/pastes",
            json={"content": "burn-secret", "isEncrypted": True, "maxReads": 1, "expiration": 3600},
        )
        self.assertEqual(cr.status_code, 201)
        paste_id = cr.get_json()["id"]

        # Cross-site fetch / form submission via Sec-Fetch-Site must be blocked with 403
        r_sfs = self.client.post(
            f"/api/pastes/{paste_id}/read",
            headers={"Sec-Fetch-Site": "cross-site"},
        )
        self.assertEqual(r_sfs.status_code, 403)

        # Cross-origin Origin header must be blocked with 403
        r_origin = self.client.post(
            f"/api/pastes/{paste_id}/read",
            headers={"Origin": "https://evil.example"},
        )
        self.assertEqual(r_origin.status_code, 403)

        # Sandboxed iframe Origin: null must be blocked with 403
        r_null = self.client.post(
            f"/api/pastes/{paste_id}/read",
            headers={"Origin": "null"},
        )
        self.assertEqual(r_null.status_code, 403)

        # Legacy browser cross-origin Referer (without Origin/Sec-Fetch-Site) must be blocked with 403
        r_ref = self.client.post(
            f"/api/pastes/{paste_id}/read",
            headers={"Referer": "https://evil.example/phish"},
        )
        self.assertEqual(r_ref.status_code, 403)

        # Paste must STILL exist (not burned by any of the blocked CSRF attempts!)
        r_ok = self.client.post(
            f"/api/pastes/{paste_id}/read",
            headers={"Sec-Fetch-Site": "same-origin", "Origin": "http://localhost"},
        )
        self.assertEqual(r_ok.status_code, 200)
        self.assertTrue(r_ok.get_json()["burned"])

    def test_paste_id_rejects_trailing_newline(self):
        from app import is_valid_paste_id

        self.assertFalse(is_valid_paste_id("abcdefgh1234\n"))
        self.assertFalse(is_valid_paste_id("abcdefgh1234\r\n"))
        self.assertEqual(self.client.get("/abcdefgh1234%0A").status_code, 404)

    def test_trusted_hosts_blocks_host_header_injection(self):
        host_app = create_app(
            "testing",
            config_overrides={"TRUSTED_HOSTS": ["paste.example.com"]},
        )
        c = host_app.test_client()
        # Trusted host works
        self.assertEqual(c.get("/", headers={"Host": "paste.example.com"}).status_code, 200)
        # Local Docker healthcheck host auto-allowed
        self.assertEqual(c.get("/health", headers={"Host": "127.0.0.1"}).status_code, 200)
        # Spoofed evil host rejected with 400
        self.assertEqual(c.get("/", headers={"Host": "evil.attacker.com"}).status_code, 400)

    def test_nul_byte_and_oversized_delete_token_rejected(self):
        r_nul = self.client.post(
            "/api/pastes",
            json={"content": "hello\x00world", "isEncrypted": False, "language": "text", "expiration": 3600},
        )
        self.assertEqual(r_nul.status_code, 400)

        cr = self.client.post(
            "/api/pastes",
            json={"content": "valid", "isEncrypted": True, "expiration": 3600},
        )
        paste_id = cr.get_json()["id"]
        r_big_tok = self.client.delete(
            f"/api/pastes/{paste_id}",
            headers={"X-Delete-Token": "A" * 512},
        )
        self.assertEqual(r_big_tok.status_code, 403)


if __name__ == "__main__":
    unittest.main()
