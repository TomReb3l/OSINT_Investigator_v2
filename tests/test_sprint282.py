"""v2.31.15: Zerion/Etherscan key acceptance fix. Mocks only."""
import asyncio
import base64
import os
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="osint-test282-"))
os.environ.setdefault("AUTH_ENABLED", "true")
os.environ["MONITORING_SCHEDULER"] = "false"

from fastapi.testclient import TestClient  # noqa: E402

from app import auth, db, guide, keyed_sources, modules  # noqa: E402
from app.main import app  # noqa: E402
from app.paths import VERSION  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


def mock_client(handler):
    class Resp:
        def __init__(self, status, body):
            self.status_code = status
            self.headers = {}
            self._body = body

        def json(self):
            return self._body

    class Client:
        def __init__(self, *a, **k):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def request(self, method, url, **kw):
            return handler(method, url, kw, Resp)

    return Client


class Base(unittest.TestCase):
    def setUp(self):
        self._old = os.environ.get("DATA_DIR")
        os.environ["DATA_DIR"] = tempfile.mkdtemp(prefix="osint-s282-")
        for env in ("ZERION_API_KEY", "ETHERSCAN_API_KEY"):
            os.environ.pop(env, None)
        db.init_db()
        auth.create_user("admin282", "admin-password-123", "admin")

    def tearDown(self):
        if self._old is None:
            os.environ.pop("DATA_DIR", None)
        else:
            os.environ["DATA_DIR"] = self._old


class KeyAcceptanceTests(Base):
    def test_zerion_chain_lookup_basic_auth_and_paste_cleanup(self):
        seen = []

        def handler(method, url, kw, Resp):
            seen.append((method, url, kw))
            return Resp(200, {"data": {"id": "ethereum"}})

        orig = keyed_sources.httpx.AsyncClient
        keyed_sources.httpx.AsyncClient = mock_client(handler)
        try:
            out = asyncio.run(keyed_sources.test_provider_key(
                "zerion", '  "zk_dev_dummy\n-1234"  '))
        finally:
            keyed_sources.httpx.AsyncClient = orig
        self.assertTrue(out["ok"], out)
        method, url, kw = seen[0]
        self.assertEqual(url, "https://api.zerion.io/v1/chains/ethereum")
        self.assertNotIn(keyed_sources.ZERO_ADDRESS, url)
        expected = "Basic " + base64.b64encode(
            b"zk_dev_dummy-1234:").decode()
        self.assertEqual(kw["headers"]["Authorization"], expected)
        self.assertNotIn("zk_dev_dummy", str(out))

    def test_etherscan_chainid_and_sanitized_detail(self):
        seen = []

        def ok_handler(method, url, kw, Resp):
            seen.append(kw)
            return Resp(200, {"status": "1", "result": {
                "creditsUsed": 1, "creditsAvailable": 99999,
                "creditLimit": 100000}})

        orig = keyed_sources.httpx.AsyncClient
        keyed_sources.httpx.AsyncClient = mock_client(ok_handler)
        try:
            out = asyncio.run(keyed_sources.test_provider_key(
                "etherscan", " dummy\nkey-9999 "))
            self.assertTrue(out["ok"], out)
            self.assertEqual(seen[0]["params"]["chainid"], 1)
            self.assertEqual(seen[0]["params"]["apikey"], "dummykey-9999")

            def err_handler(method, url, kw, Resp):
                return Resp(200, {"status": "0", "message": "NOTOK",
                                  "result": "Missing chainid dummykey-9999"})

            keyed_sources.httpx.AsyncClient = mock_client(err_handler)
            out = asyncio.run(keyed_sources.test_provider_key(
                "etherscan", "dummykey-9999"))
        finally:
            keyed_sources.httpx.AsyncClient = orig
        self.assertFalse(out["ok"])
        self.assertEqual(out["status"], "provider_error")
        self.assertIn("Missing chainid", out["message"])
        self.assertNotIn("dummykey", str(out))

    def test_typed_valid_key_test_saves_and_status_updates(self):
        def handler(method, url, kw, Resp):
            return Resp(200, {"data": {"id": "ethereum"}})

        orig = keyed_sources.httpx.AsyncClient
        keyed_sources.httpx.AsyncClient = mock_client(handler)
        try:
            with TestClient(app) as client:
                r = client.post("/api/auth/login", json={
                    "username": "admin282",
                    "password": "admin-password-123"})
                self.assertEqual(r.status_code, 200, r.text)
                r = client.post("/api/settings/api-keys/zerion/test",
                                json={"key": " zk_dummy\n-7777 "})
                self.assertEqual(r.status_code, 200, r.text)
                body = r.json()
                self.assertTrue(body["ok"], body)
                self.assertTrue(body["saved"], body)
                self.assertTrue(body["configured"], body)
                self.assertNotIn("zk_dummy", r.text)
                rows = client.get("/api/settings/api-keys").json()["providers"]
                zerion = next(x for x in rows if x["id"] == "zerion")
                self.assertTrue(zerion["configured"])
                self.assertEqual(zerion["state"], "tested")
                self.assertEqual(zerion["masked"], "…7777")
        finally:
            keyed_sources.httpx.AsyncClient = orig

    def test_normalize_and_version_docs(self):
        self.assertEqual(modules.normalize_api_key(' "ab cd\n1234" '),
                         "abcd1234")
        self.assertEqual(VERSION, "2.31.15")
        self.assertIn("v2.31.15", str(guide.guide_view("el")))
        self.assertIn("v2.31.15", str(guide.guide_view("en")))
        js = (ROOT / "static/app.js").read_text(encoding="utf-8")
        self.assertIn("Δοκιμή & αποθήκευση", js)
        self.assertIn("r.saved", js)
        self.assertIn("Version 2.31.15",
                      (ROOT / "README.md").read_text(encoding="utf-8"))
        self.assertIn("## 2.31.15",
                      (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()


class WelcomeModalTests(unittest.TestCase):
    def test_welcome_three_actions_one_row_compact(self):
        css = (ROOT / "static/styles.css").read_text(encoding="utf-8")
        js = (ROOT / "static/app.js").read_text(encoding="utf-8")
        html = (ROOT / "static/index.html").read_text(encoding="utf-8")
        for token in ("#welcomepanel .welcome-card",
                      "width: min(680px, 100%)",
                      "grid-template-columns: repeat(3, minmax(0, 1fr))",
                      "@media (max-width: 420px)",
                      "@media (max-width: 340px)"):
            self.assertIn(token, css)
        for token in ('welcome_start: "Ξεκίνα οδηγό"',
                      'welcome_later: "Αργότερα"',
                      'welcome_dont: "Να μην εμφανίζεται ξανά"'):
            self.assertIn(token, js)
        self.assertIn('id="welcomestart"', html)
        self.assertIn('id="welcomelater"', html)
        self.assertIn('id="welcomedont"', html)
