"""v2.20.1 API-key usage meter: local counter, official headers,
estimate honesty, 429, reset, admin limit, role access."""
import asyncio
import os
import tempfile
import unittest
from datetime import datetime, timezone

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="osint-test20-"))
os.environ.setdefault("MONITORING_SCHEDULER", "false")

from app import api_usage, db, keyed_sources, modules  # noqa: E402

NOW = datetime.now(timezone.utc).replace(hour=12, minute=0,
                                         second=0, microsecond=0)


class UsageMeter(unittest.TestCase):
    def setUp(self):
        db.init_db()
        for p in modules.PROVIDERS:
            api_usage.reset_counter(p, "test")
        modules.set_setting("api_usage_limits", {}, "test")

    def test_estimate_from_local_use(self):
        for _ in range(10):
            api_usage.record("virustotal", 200, now=NOW)
        st = api_usage.status("virustotal", NOW)
        self.assertEqual(st["headline"]["kind"], "estimate")
        self.assertEqual(st["headline"]["used"], 10)
        self.assertEqual(st["headline"]["remaining"], 490)
        from datetime import timedelta
        self.assertEqual(st["headline"]["reset_at"],
                         (NOW + timedelta(days=1)).strftime(
                             "%Y-%m-%dT00:00:00Z"))
        self.assertFalse(st["low"])

    def test_429_counted_and_low_warning(self):
        api_usage.set_limit("pulsedive", 10, "day", "admin")
        for _ in range(8):
            api_usage.record("pulsedive", 200, now=NOW)
        api_usage.record("pulsedive", 429, now=NOW)
        st = api_usage.status("pulsedive", NOW)
        self.assertEqual(st["rate_limited_today"], 1)
        self.assertTrue(st["low"])  # 1/10 remaining
        self.assertTrue(api_usage.warnings_for(["pulsedive"]))

    def test_official_headers_abuseipdb(self):
        from datetime import timedelta
        reset = int((NOW + timedelta(days=1)).timestamp())
        api_usage.record("abuseipdb", 200, {
            "X-RateLimit-Limit": "1000", "X-RateLimit-Remaining": "42",
            "X-RateLimit-Reset": str(reset)}, now=NOW)
        st = api_usage.status("abuseipdb", NOW)
        self.assertEqual(st["headline"]["kind"], "official")
        self.assertEqual(st["headline"]["remaining"], 42)
        self.assertEqual(st["headline"]["used"], 958)

    def test_official_headers_urlscan(self):
        from datetime import timedelta
        reset = (NOW + timedelta(days=1)).strftime(
            "%Y-%m-%dT00:00:00.000Z")
        api_usage.record("urlscan", 200, {
            "X-Rate-Limit-Limit": "1000", "X-Rate-Limit-Remaining": "900",
            "X-Rate-Limit-Window": "day",
            "X-Rate-Limit-Reset": reset}, now=NOW)
        st = api_usage.status("urlscan", NOW)
        self.assertEqual(st["headline"]["kind"], "official")
        self.assertEqual(st["headline"]["remaining"], 900)

    def test_unknown_limit_until_admin_sets(self):
        st = api_usage.status("hibp", NOW)
        self.assertIsNone(st["headline"])
        self.assertEqual(st["limit_source"], "unknown")
        api_usage.set_limit("hibp", 100, "month", "admin")
        st = api_usage.status("hibp", NOW)
        self.assertEqual(st["headline"]["remaining"], 100)
        self.assertEqual(st["limit_source"], "admin")
        api_usage.set_limit("hibp", None, "day", "admin")
        self.assertIsNone(api_usage.status("hibp", NOW)["headline"])

    def test_reset_counter_and_audit(self):
        api_usage.record("otx", 200, now=NOW)
        api_usage.reset_counter("otx", "admin")
        self.assertEqual(api_usage.status("otx", NOW)["calls_total"], 0)
        with db.connect() as conn:
            rows = conn.execute(
                "SELECT action FROM audit_log WHERE action LIKE "
                "'api_usage%'").fetchall()
        self.assertTrue(rows)

    def test_no_key_or_target_stored(self):
        api_usage.record("virustotal", 200, now=NOW)
        with db.connect() as conn:
            cols = [r[1] for r in conn.execute(
                "PRAGMA table_info(api_usage_daily)")]
        self.assertNotIn("target", cols)
        self.assertNotIn("key", cols)

    def test_keyed_request_records_429_mock(self):
        class Resp:
            status_code = 429
            headers = {}
            content = b"{}"

            def json(self):
                return {}

        class Client:
            def __init__(self, *a, **k):
                pass

            async def __aenter__(self):
                return self

            async def __aexit__(self, *a):
                return False

            async def request(self, *a, **k):
                return Resp()

        orig = keyed_sources.httpx.AsyncClient
        keyed_sources.httpx.AsyncClient = Client
        try:
            data, unknown = asyncio.run(keyed_sources._request(
                "GET", "https://example.invalid", "VirusTotal",
                "virustotal"))
        finally:
            keyed_sources.httpx.AsyncClient = orig
        self.assertIsNone(data)
        self.assertEqual(unknown["status"], "unknown")
        st = api_usage.status("virustotal")
        self.assertGreaterEqual(st["rate_limited_today"], 1)

    def test_roles_endpoint(self):
        from fastapi.testclient import TestClient
        from app import auth
        from app.main import app
        # fresh users for this module DB
        for name, role in (("usage_admin", "admin"),
                           ("usage_inv", "investigator"),
                           ("usage_view", "viewer")):
            try:
                auth.create_user(name, "Usage-Test-Pass-123!", role)
            except Exception:
                pass
        c = TestClient(app)
        for name, expected in (("usage_admin", 200), ("usage_inv", 200),
                               ("usage_view", 403)):
            r = c.post("/api/auth/login", json={
                "username": name, "password": "Usage-Test-Pass-123!"})
            self.assertEqual(r.status_code, 200, r.text)
            r = c.get("/api/api-usage")
            self.assertEqual(r.status_code, expected, name)
            if expected == 200:
                self.assertEqual(len(r.json()["providers"]), 13)
            c.post("/api/auth/logout")


if __name__ == "__main__":
    unittest.main()
