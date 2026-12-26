"""API smoke tests with a temporary DATA_DIR (no network lookups:
IBAN validation is local; connectivity is mocked)."""
import os
import tempfile
import unittest
from unittest import mock

_TMP = tempfile.mkdtemp(prefix="osint-test-data-")
os.environ["DATA_DIR"] = _TMP
os.environ["AUTH_ENABLED"] = "true"
os.environ.pop("ADMIN_USER", None)
os.environ.pop("ADMIN_PASS", None)

from fastapi.testclient import TestClient  # noqa: E402

from app import main  # noqa: E402


class ApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(main.app)
        cls.client.__enter__()

    @classmethod
    def tearDownClass(cls):
        cls.client.__exit__(None, None, None)

    def test_health_and_connectivity_and_iban_flow(self):
        health = self.client.get("/api/health")
        self.assertEqual(health.status_code, 200)
        self.assertEqual(health.json()["version"], "2.31.22")

        async def fake_connectivity(force=False, lang="el"):
            return {"online": False, "checked_at": "2026-12-18T00:00:00Z",
                    "endpoints": [], "message": "offline (test)"}

        with mock.patch.object(main.connectivity, "check_connectivity",
                               fake_connectivity):
            conn = self.client.get("/api/connectivity")
        self.assertEqual(conn.status_code, 200)
        self.assertFalse(conn.json()["online"])

        setup = self.client.post(
            "/api/auth/setup",
            json={"username": "admin", "password": "test-password-123"})
        self.assertIn(setup.status_code, (200, 403))  # 403 if rerun on same DB
        login = self.client.post(
            "/api/auth/login",
            json={"username": "admin", "password": "test-password-123"})
        self.assertEqual(login.status_code, 200)

        inv = self.client.post(
            "/api/investigate",
            json={"target": "GR16 0110 1250 0000 0001 2300 695"})
        self.assertEqual(inv.status_code, 200, inv.text)
        body = inv.json()
        self.assertEqual(body["type"], "iban")
        self.assertTrue(body["sha256"])

        bad = self.client.post(
            "/api/investigate",
            json={"target": "GR1601101250000000012300696", "type": "iban"})
        self.assertEqual(bad.status_code, 400)


if __name__ == "__main__":
    unittest.main()
