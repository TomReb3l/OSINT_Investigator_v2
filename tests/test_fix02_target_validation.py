"""FIX-02 regression tests (Browserbase D2): a malformed dotted quad such as
999.999.999.999 must be rejected as an invalid IP address and must never fall
back to a username investigation. Offline and deterministic."""
import os
import tempfile
import unittest
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="osint-fix02-"))
os.environ.setdefault("AUTH_ENABLED", "true")
os.environ.setdefault("MONITORING_SCHEDULER", "false")

import httpx  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app import auth, db, lookups, main  # noqa: E402

MALFORMED = ["999.999.999.999", "256.1.1.1", "1.2.3.400", "01.02.03.04",
             "300.300.300.300"]
VALID_USERNAMES = ["john.doe42", "torvalds", "user_1", "demo-investigator",
                   "john.doe.42.x", "1.2.3.4abc", "v1.2.3.4x", "1.2.3"]


async def _offline(self, request, **kwargs):
    raise httpx.ConnectError("offline (test)", request=request)


class DetectTypeTests(unittest.TestCase):
    def test_malformed_dotted_quad_is_ip_never_username(self):
        for target in MALFORMED:
            self.assertEqual(lookups.detect_type(target), "ip", target)

    def test_valid_ips_unchanged(self):
        for target in ("8.8.8.8", "192.168.1.1", "::1", "2606:4700::6810:84e5"):
            self.assertEqual(lookups.detect_type(target), "ip", target)

    def test_valid_usernames_still_usernames(self):
        for target in VALID_USERNAMES:
            self.assertEqual(lookups.detect_type(target), "username", target)

    def test_lookup_rejects_without_any_network_call(self):
        sent = []

        async def spy(self, request, **kwargs):
            sent.append(str(request.url))
            raise httpx.ConnectError("offline", request=request)

        import asyncio
        with mock.patch.object(httpx.AsyncClient, "send", spy):
            for target in MALFORMED:
                with self.assertRaises(lookups.LookupError_):
                    asyncio.run(lookups.investigate(target, "", lang="en"))
        self.assertEqual(sent, [])


class ApiTargetValidation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._env = mock.patch.dict(os.environ, {"DATA_DIR": tempfile.mkdtemp(prefix="osint-fix02-")})
        cls._env.start()
        cls.addClassCleanup(cls._env.stop)
        main._rate.clear()
        db.init_db()
        try:
            auth.create_user("fix02admin", "fix02-admin-password", "admin")
        except Exception:
            pass
        cls.client = TestClient(main.app)
        cls.client.__enter__()
        cls.client.post("/api/auth/login", json={
            "username": "fix02admin", "password": "fix02-admin-password"})

    @classmethod
    def tearDownClass(cls):
        cls.client.__exit__(None, None, None)

    def setUp(self):
        patcher = mock.patch.object(httpx.AsyncClient, "send", _offline)
        patcher.start()
        self.addCleanup(patcher.stop)

    def stored(self):
        with db.connect() as conn:
            return conn.execute(
                "SELECT COUNT(*) FROM investigations").fetchone()[0]

    def test_auto_detect_rejected_on_investigate_and_quick(self):
        before = self.stored()
        for endpoint in ("/api/investigate", "/api/quick"):
            for target in MALFORMED:
                r = self.client.post(endpoint, json={"target": target})
                self.assertEqual(r.status_code, 400, (endpoint, target, r.text))
                self.assertIn("IP", r.json()["detail"])
        self.assertEqual(self.stored(), before)  # nothing was recorded

    def test_empty_type_behaves_like_auto_detect(self):
        r = self.client.post("/api/investigate",
                             json={"target": "999.999.999.999", "type": ""})
        self.assertEqual(r.status_code, 400, r.text)

    def test_explicit_ip_validation_unchanged(self):
        r = self.client.post("/api/investigate",
                             json={"target": "999.999.999.999", "type": "ip"})
        self.assertEqual(r.status_code, 400)

    def test_message_follows_language(self):
        en = self.client.post("/api/investigate", headers={"X-Lang": "en"},
                              json={"target": "999.999.999.999"}).json()["detail"]
        el = self.client.post("/api/investigate", headers={"X-Lang": "el"},
                              json={"target": "999.999.999.999"}).json()["detail"]
        self.assertEqual(en, "Invalid IP address.")
        self.assertEqual(el, "Μη έγκυρη διεύθυνση IP.")

    def test_valid_username_and_ip_still_investigated(self):
        for target, expected in (("john.doe42", "username"), ("8.8.8.8", "ip")):
            r = self.client.post("/api/investigate", json={"target": target})
            self.assertEqual(r.status_code, 200, (target, r.text))
            self.assertEqual(r.json()["type"], expected)

    def test_explicit_username_choice_is_not_overridden(self):
        # FIX-11 (supervisor decision): a malformed dotted quad is rejected
        # even when Username is chosen explicitly (see test_fix11_*); the
        # explicit choice is still honoured for everything else.
        r = self.client.post("/api/investigate", json={
            "target": "999.999.999.999", "type": "username", "force": True})
        self.assertEqual(r.status_code, 400, r.text)
        r = self.client.post("/api/investigate", json={
            "target": "torvalds", "type": "username", "force": True})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["type"], "username")


if __name__ == "__main__":
    unittest.main()
