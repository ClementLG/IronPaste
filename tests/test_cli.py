# tests/test_cli.py

import base64
import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from werkzeug.serving import make_server

from app import create_app
from cli import ironpaste_cli as cli
from database import db

ROOT_DIR = Path(__file__).resolve().parent.parent


class IronPasteCliTestCase(unittest.TestCase):
    # ------------------------------------------------------------------
    # Crypto & Input Validation Security
    # ------------------------------------------------------------------

    def test_encrypt_decrypt_roundtrip_and_padding(self):
        secret = "Secret <script>alert(1)</script> 🔐 café"
        pwd = cli.generate_password()
        self.assertEqual(len(pwd), 43)

        enc = cli.encrypt_payload(secret, "markdown", pwd, strength="standard")
        env = json.loads(enc)
        self.assertEqual(env["v"], 2)
        self.assertEqual(env["kdf"], "PBKDF2-SHA512")
        self.assertEqual(env["iter"], 600_000)
        self.assertEqual(len(base64.b64decode(env["salt"])), 32)
        self.assertEqual((len(base64.b64decode(env["ct"])) - 16) % 256, 0)

        dec = cli.decrypt_payload(enc, pwd)
        self.assertEqual(dec, {"text": secret, "language": "markdown"})

        # Wrong password, AAD tampering, KDF-version mismatch, bad iter bounds, oversized password
        self.assertIsNone(cli.decrypt_payload(enc, "wrong"))
        self.assertIsNone(cli.decrypt_payload(enc, "x" * 2000))
        self.assertIsNone(cli.decrypt_payload(json.dumps({**env, "iter": 600_001}), pwd))
        self.assertIsNone(cli.decrypt_payload(json.dumps({**env, "kdf": "PBKDF2-SHA256"}), pwd))
        self.assertIsNone(cli.decrypt_payload(json.dumps({**env, "iter": 999_999_999}), pwd))
        self.assertIsNone(cli.decrypt_payload(json.dumps({**env, "iter": 100}), pwd))

    def test_cross_interop_python_cli_and_browser_webcrypto_js(self):
        """Verify true bidirectional encryption/decryption between cli/ironpaste_cli.py and static/js/crypto.js."""
        secret = "Cross-Interop Test 🚀 <img src=x onerror=alert(1)> — ligne 2"
        password = "p@ss%20#interop&2026!"

        # 1. Encrypt in Python CLI -> Decrypt in browser static/js/crypto.js (Node WebCrypto)
        py_ct = cli.encrypt_payload(secret, "python", password, strength="standard")
        node_script = r"""
import fs from 'node:fs';
import vm from 'node:vm';
import { webcrypto } from 'node:crypto';

const sb = vm.createContext({
  window: { crypto: webcrypto },
  TextEncoder, TextDecoder, Uint8Array, btoa, atob, JSON, Number, Math, String, Object, Error,
});
vm.runInContext(fs.readFileSync('static/js/crypto.js', 'utf8'), sb);
const cryptoUtils = vm.runInContext('cryptoUtils', sb);

const input = JSON.parse(fs.readFileSync(0, 'utf8'));
const dec = await cryptoUtils.decryptPayload(input.py_ct, input.password);
const js_ct = await cryptoUtils.encryptPayload(input.secret, 'yaml', input.password, 'standard');
process.stdout.write(JSON.stringify({ dec, js_ct }));
"""
        proc = subprocess.run(
            ["node", "--input-type=module", "-e", node_script],
            input=json.dumps({"py_ct": py_ct, "password": password, "secret": secret}),
            text=True,
            capture_output=True,
            cwd=str(ROOT_DIR),
            check=True,
            timeout=20,
        )
        res = json.loads(proc.stdout)
        self.assertEqual(res["dec"], {"text": secret, "language": "python"})

        # 2. Decrypt browser JS ciphertext in Python CLI
        py_dec = cli.decrypt_payload(res["js_ct"], password)
        self.assertEqual(py_dec, {"text": secret, "language": "yaml"})

    def test_url_https_enforcement_and_duration_bounds(self):
        # Plain HTTP to remote host refused by default
        with self.assertRaises(cli.IronPasteError):
            cli.normalize_server_url("http://paste.example.com")

        # Allowed with explicit opt-in or on localhost
        self.assertEqual(
            cli.normalize_server_url("http://paste.example.com/", allow_insecure_http=True),
            "http://paste.example.com",
        )
        self.assertEqual(
            cli.normalize_server_url("http://127.0.0.1:5005/"),
            "http://127.0.0.1:5005",
        )
        # Embedded credentials rejected
        with self.assertRaises(cli.IronPasteError):
            cli.normalize_server_url("https://user:pass@paste.example.com")

        # Duration bounds (1m to 30d strictly enforced)
        self.assertEqual(cli.parse_duration("1m"), 60)
        self.assertEqual(cli.parse_duration("1h"), 3600)
        self.assertEqual(cli.parse_duration("30d"), 30 * 86400)
        for bad in ("0", "59s", "31d", "99999999", "-5m", "never"):
            with self.assertRaises(cli.IronPasteError, msg=f"Expected failure for {bad!r}"):
                cli.parse_duration(bad)

    def test_parse_paste_target_strips_fragment_and_validates_id(self):
        base, pid, frag = cli.parse_paste_target(
            "https://paste.example.com/AbCdEf0123456789#my%23pass%201",
            None,
        )
        self.assertEqual(base, "https://paste.example.com")
        self.assertEqual(pid, "AbCdEf0123456789")
        self.assertEqual(frag, "my#pass 1")

        with self.assertRaises(cli.IronPasteError):
            cli.parse_paste_target("https://paste.example.com/bad!id", None)

    def test_output_file_refuses_overwrite_without_force(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            target = Path(tmpdir) / "secret.txt"
            cli._write_output_file(target, "first", force=False)
            self.assertEqual(target.read_text(encoding="utf-8"), "first")

            with self.assertRaises(cli.IronPasteError):
                cli._write_output_file(target, "second", force=False)

            cli._write_output_file(target, "second", force=True)
            self.assertEqual(target.read_text(encoding="utf-8"), "second")

    # ------------------------------------------------------------------
    # Live End-to-End CLI <-> Flask Server Test
    # ------------------------------------------------------------------

    def test_live_cli_send_get_burn_and_delete_against_server(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            db_file = os.path.join(tmpdir, "cli_e2e.db")
            app = create_app(
                "testing",
                config_overrides={
                    "SQLALCHEMY_DATABASE_URI": f"sqlite:///{db_file}",
                    "RATELIMIT_ENABLED": False,
                },
            )
            with app.app_context():
                db.create_all()

            server = make_server("127.0.0.1", 0, app, threaded=True)
            port = server.server_port
            base_url = f"http://127.0.0.1:{port}"
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()

            try:
                # 1. Send encrypted paste from file with --reads 2 and --expire 1h
                src_file = Path(tmpdir) / "snippet.py"
                src_file.write_text("def secure():\n    return 42\n", encoding="utf-8", newline="\n")

                out_buf, err_buf = io.StringIO(), io.StringIO()
                with redirect_stdout(out_buf), redirect_stderr(err_buf):
                    rc = cli.main(
                        [
                            "--url",
                            base_url,
                            "send",
                            str(src_file),
                            "--expire",
                            "1h",
                            "--reads",
                            "2",
                            "--json",
                        ]
                    )
                self.assertEqual(rc, 0, err_buf.getvalue())
                created = json.loads(out_buf.getvalue())
                paste_url_with_pwd = f"{created['url']}#{created['password']}"

                # 2. First get -> stdout has exact plaintext, stderr shows Read 1/2
                out1, err1 = io.StringIO(), io.StringIO()
                with redirect_stdout(out1), redirect_stderr(err1):
                    rc1 = cli.main(["get", paste_url_with_pwd])
                self.assertEqual(rc1, 0, err1.getvalue())
                self.assertEqual(out1.getvalue(), "def secure():\n    return 42\n")
                self.assertIn("Read 1/2", err1.getvalue())

                # 3. Second get -> burned!
                out2, err2 = io.StringIO(), io.StringIO()
                with redirect_stdout(out2), redirect_stderr(err2):
                    rc2 = cli.main(["get", paste_url_with_pwd])
                self.assertEqual(rc2, 0, err2.getvalue())
                self.assertEqual(out2.getvalue(), "def secure():\n    return 42\n")
                self.assertIn("permanently destroyed", err2.getvalue())

                # 4. Third get -> 404
                out3, err3 = io.StringIO(), io.StringIO()
                with redirect_stdout(out3), redirect_stderr(err3):
                    rc3 = cli.main(["get", paste_url_with_pwd])
                self.assertEqual(rc3, 1)
                self.assertIn("404", err3.getvalue())

                # 5. Send via stdin and delete via --token-env
                out4, err4 = io.StringIO(), io.StringIO()
                with (
                    patch.object(sys, "stdin", io.StringIO("ephemeral stdin secret")),
                    redirect_stdout(out4),
                    redirect_stderr(err4),
                ):
                    rc4 = cli.main(["--url", base_url, "send", "--expire", "5m", "--json"])
                self.assertEqual(rc4, 0, err4.getvalue())
                created2 = json.loads(out4.getvalue())

                os.environ["TEST_IRONPASTE_DEL_TOK"] = created2["delete_token"]
                try:
                    out5, err5 = io.StringIO(), io.StringIO()
                    with redirect_stdout(out5), redirect_stderr(err5):
                        rc5 = cli.main(
                            [
                                "--url",
                                base_url,
                                "delete",
                                created2["id"],
                                "--token-env",
                                "TEST_IRONPASTE_DEL_TOK",
                            ]
                        )
                    self.assertEqual(rc5, 0, err5.getvalue())
                finally:
                    os.environ.pop("TEST_IRONPASTE_DEL_TOK", None)

                # Confirm deleted paste returns 404
                out6, err6 = io.StringIO(), io.StringIO()
                with redirect_stdout(out6), redirect_stderr(err6):
                    rc6 = cli.main(["--url", base_url, "get", f"{created2['id']}#{created2['password']}"])
                self.assertEqual(rc6, 1)
                self.assertIn("404", err6.getvalue())

            finally:
                server.shutdown()
                server.server_close()
                with app.app_context():
                    db.session.remove()
                    db.engine.dispose()


if __name__ == "__main__":
    unittest.main()
