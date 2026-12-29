import hashlib
import sqlite3
import tempfile
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from threading import Barrier
import io
import shutil
import subprocess
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from app import backup, security


class SecurityRegressionTests(unittest.TestCase):
    def test_db_connection_closed_on_initialization_failure(self):
        from unittest.mock import Mock
        from app import db
        for failing_call in (1, 2):
            with self.subTest(failing_call=failing_call):
                conn = Mock()
                failure = sqlite3.OperationalError("synthetic PRAGMA failure")
                conn.execute.side_effect = [None] * (failing_call - 1) + [failure]
                with patch.object(db, "db_path", return_value=Path("unused.db")), patch.object(db.sqlite3, "connect", return_value=conn):
                    with self.assertRaises(sqlite3.OperationalError) as error:
                        with db.connect():
                            self.fail("connection yielded after initialization failure")
                self.assertIs(error.exception, failure)
                conn.rollback.assert_called_once_with()
                conn.close.assert_called_once_with()
                conn.commit.assert_not_called()

    def test_totp_ascii_and_replay(self):
        secret = security.generate_secret()
        at = 1800000000
        code = security.totp_code(secret, at)
        step = security.verify_totp(secret, code, at=at)
        self.assertIsNotNone(step)
        self.assertIsNone(security.verify_totp(secret, code, last_step=step, at=at))
        self.assertIsNone(security.verify_totp(secret, "１２３４５６", at=at))

    def test_backup_code_concurrent_consumption(self):
        with tempfile.TemporaryDirectory() as folder:
            database = str(Path(folder) / "security.db")
            code, salt = "ABCDE-FGHJK", "test-salt"
            with closing(sqlite3.connect(database)) as conn, conn:
                conn.execute("CREATE TABLE totp_backup_codes (id INTEGER PRIMARY KEY, user_id INTEGER, code_hash TEXT, salt TEXT, used_at TEXT)")
                conn.execute("INSERT INTO totp_backup_codes VALUES (1, 1, ?, ?, '')",
                             (security._hash_backup(code, salt), salt))
            @contextmanager
            def connect():
                conn = sqlite3.connect(database, timeout=10)
                conn.row_factory = sqlite3.Row
                try:
                    with conn:
                        yield conn
                finally:
                    conn.close()
            barrier = Barrier(2)
            original = security._hash_backup
            def synchronized_hash(value, value_salt):
                result = original(value, value_salt)
                barrier.wait(timeout=10)
                return result
            with patch.object(security.db, "connect", connect), patch.object(security, "_hash_backup", synchronized_hash):
                with ThreadPoolExecutor(max_workers=2) as pool:
                    results = list(pool.map(lambda _: security.consume_backup_code(1, code), range(2)))
            self.assertEqual(sorted(results), [False, True])
            with patch.object(security.db, "connect", connect):
                self.assertFalse(security.consume_backup_code(1, code))

    def test_capture_viewer_denied_before_side_effects(self):
        import asyncio
        from fastapi import HTTPException
        from starlette.requests import Request
        from unittest.mock import AsyncMock
        from app import main
        user = {"id": 1, "username": "viewer-test", "role": "viewer"}
        body = main.CaptureIn(url="https://example.org")
        for path, endpoint, args in (
            ("/api/capture", main.capture_url, (body,)),
            ("/api/cases/1/capture", main.capture_url_in_case, (1, body)),
        ):
            with self.subTest(path=path):
                request = Request({"type": "http", "method": "POST", "path": path, "headers": []})
                with patch.object(main, "current_user", return_value=user), patch.object(main, "is_demo_user", return_value=False), patch.object(main, "run_capture", new_callable=AsyncMock) as capture, patch.object(main, "rate_check") as rate, patch.object(main, "get_case_for_user") as case:
                    with self.assertRaises(HTTPException) as error:
                        asyncio.run(endpoint(*args, request))
                    self.assertEqual(error.exception.status_code, 403)
                    capture.assert_not_called()
                    rate.assert_not_called()
                    case.assert_not_called()

    def test_capture_network_validation(self):
        import asyncio
        from unittest.mock import AsyncMock
        from app import capture
        with patch.object(capture, "proxy_url", return_value=""):
            for url in ("http://127.0.0.1", "http://169.254.169.254",
                        "http://[::1]", "http://localhost",
                        "https://user:password@example.org", "file:///tmp/test"):
                with self.subTest(url=url), self.assertRaises(capture.CaptureError):
                    asyncio.run(capture.validate_url(url))
            for addresses in ([], ["10.0.0.1"], ["8.8.8.8", "192.168.1.1"]):
                with self.subTest(addresses=addresses), patch.object(capture, "_resolve", new_callable=AsyncMock, return_value=addresses):
                    with self.assertRaises(capture.CaptureError):
                        asyncio.run(capture.validate_url("https://example.org"))
            with patch.object(capture, "_resolve", new_callable=AsyncMock, return_value=["8.8.8.8"]):
                self.assertEqual(asyncio.run(capture.validate_url("https://example.org")), "https://example.org")

    def test_capture_redirect_to_private_address(self):
        import asyncio
        import httpx
        from unittest.mock import AsyncMock
        from app import capture
        requests = []
        def handler(request):
            requests.append(str(request.url))
            return httpx.Response(302, headers={"Location": "http://127.0.0.1/"})
        async def run():
            async with httpx.AsyncClient(transport=httpx.MockTransport(handler), trust_env=False) as client:
                await capture.safe_get(client, "https://example.org")
        with patch.object(capture, "proxy_url", return_value=""), patch.object(capture, "_resolve", new_callable=AsyncMock, return_value=["8.8.8.8"]):
            with self.assertRaises(capture.CaptureError):
                asyncio.run(run())
        self.assertEqual(requests, ["https://example.org"])

    def test_local_encryption_key_persistence(self):
        import os
        from app import modules
        with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ, {"SETTINGS_SECRET": ""}), patch.object(modules.db, "data_dir", return_value=Path(folder)):
            first = modules._secret_bytes()
            self.assertEqual(first, modules._secret_bytes())
            keyfile = Path(folder) / ".settings_secret"
            self.assertEqual(first, hashlib.sha256(keyfile.read_bytes().strip()).digest())
            encrypted = modules.encrypt_secret("synthetic-test-secret")
            self.assertEqual(modules.decrypt_secret(encrypted), "synthetic-test-secret")
            keyfile.write_bytes(b"invalid")
            with self.assertRaises(RuntimeError):
                modules._secret_bytes()
            self.assertEqual(keyfile.read_bytes(), b"invalid")

    def test_local_encryption_key_write_failure(self):
        import os
        from app import modules
        with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ, {"SETTINGS_SECRET": ""}), patch.object(modules.db, "data_dir", return_value=Path(folder)), patch.object(modules.os, "open", side_effect=PermissionError("synthetic failure")):
            with self.assertRaises(PermissionError):
                modules._secret_bytes()

    def test_legacy_encryption_read_compatibility(self):
        from app import modules
        with patch.object(modules, "_secret_bytes", return_value=b"x" * 32):
            with patch.object(modules, "_fernet", return_value=None):
                legacy = modules.encrypt_secret("synthetic-legacy-secret")
            self.assertTrue(legacy.startswith("v1:"))
            self.assertEqual(modules.decrypt_secret(legacy), "synthetic-legacy-secret")
            import base64
            raw = bytearray(base64.b64decode(legacy[3:]))
            raw[-1] ^= 1
            self.assertIsNone(modules.decrypt_secret("v1:" + base64.b64encode(raw).decode()))

    def archive(self, entries):
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w") as archive:
            for name, data in entries:
                archive.writestr(name, data)
        header = {"manifest": [{"path": name, "sha256": hashlib.sha256(data).hexdigest()}
                               for name, data in entries]}
        return header, stream.getvalue()

    def test_archive_paths(self):
        self.assertTrue(backup.verify_zip(*self.archive([("osint.db", b"db")]))["manifest_ok"])
        for name in ("../escape", "uploads/../escape", "uploads\\escape", "other/file", "/absolute"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                backup.verify_zip(*self.archive([("osint.db", b"db"), (name, b"x")]))

    def test_archive_expanded_limit(self):
        with patch.object(backup, "MAX_BACKUP_BYTES", 4), self.assertRaises(ValueError):
            backup.verify_zip(*self.archive([("osint.db", b"12345")]))

    @unittest.skipUnless(shutil.which("node"), "requires node")
    def test_safe_href(self):
        source = (Path(__file__).resolve().parents[1] / "static/app.js").read_text(encoding="utf-8")
        start = source.index("function safeHref(")
        function = source[start:source.index("\n}", start)+2]
        subprocess.run(["node"], input=function + """
const assert = require("node:assert");
for (const url of ["javascript:alert(1)", "//example.org", "data:text/html,x", "/\\\\example.org"])
    assert.equal(safeHref(url), "#");
for (const url of ["https://example.org", "/api/file", "#section"])
    assert.equal(safeHref(url), url);
""", text=True, encoding="utf-8", check=True)
