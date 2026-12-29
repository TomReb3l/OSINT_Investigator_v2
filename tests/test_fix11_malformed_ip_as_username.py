"""FIX-11 regression tests: a malformed dotted quad (four groups of 1-3
digits that is not a valid IPv4, e.g. 999.999.999.999) is rejected even when
the Username card is chosen explicitly, before any platform request is made.
Valid usernames (john.doe42, 1.2.3, v1.2.3.4) keep working. Offline."""
import asyncio
import os
import tempfile
import unittest
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="osint-fix11-"))
os.environ.setdefault("AUTH_ENABLED", "true")
os.environ.setdefault("MONITORING_SCHEDULER", "false")

import httpx  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app import auth, db, i18n, lookups, main  # noqa: E402

MALFORMED = ["999.999.999.999", "256.1.1.1", "1.2.3.400", "01.02.03.04",
             "300.300.300.300", "0.0.0.256", "@999.999.999.999",
             " 999.999.999.999 "]
VALID = ["john.doe42", "1.2.3", "v1.2.3.4", "1.2.3.4abc", "user_1",
         "john.doe.42.x", "torvalds"]
GREEK = ("Η τιμή έχει μορφή διεύθυνσης IPv4 αλλά δεν είναι έγκυρη")
ENGLISH = "looks like an IPv4 address but is not a valid one"


class Spy:
    """Records every outgoing request; usable as a patched AsyncClient.send."""

    def __init__(self):
        self.urls = []

    def __get__(self, obj, objtype=None):
        async def send(request, *args, **kwargs):
            self.urls.append(str(request.url))
            raise httpx.ConnectError("offline (test)", request=request)
        return send


class Predicate(unittest.TestCase):
    def test_malformed_values(self):
        for value in MALFORMED:
            self.assertTrue(lookups.is_malformed_dotted_quad(value.lstrip("@")),
                            value)

    def test_valid_values_and_valid_ips_are_not_malformed(self):
        for value in VALID + ["8.8.8.8", "192.168.1.1", "0.0.0.0", "::1", ""]:
            self.assertFalse(lookups.is_malformed_dotted_quad(value), value)

    def test_message_has_english_translation(self):
        self.assertIn(ENGLISH, i18n.translate_text(
            lookups.MALFORMED_IP_AS_USERNAME, "en"))
        self.assertEqual(i18n.translate_text(
            lookups.MALFORMED_IP_AS_USERNAME, "el"),
            lookups.MALFORMED_IP_AS_USERNAME)


class LookupLayer(unittest.TestCase):
    def test_explicit_username_rejected_without_any_request(self):
        spy = Spy()
        with mock.patch.object(httpx.AsyncClient, "send", spy):
            for value in MALFORMED:
                for lang, needle in (("el", GREEK), ("en", ENGLISH)):
                    with self.assertRaises(lookups.LookupError_, msg=value) as c:
                        asyncio.run(lookups.investigate(
                            value, "username", lang=lang))
                    self.assertIn(needle, str(c.exception))
        self.assertEqual(spy.urls, [])

    def test_valid_usernames_still_probe_platforms(self):
        for value in VALID:
            spy = Spy()
            with mock.patch.object(httpx.AsyncClient, "send", spy):
                result = asyncio.run(lookups.investigate(
                    value, "username", lang="en"))
            self.assertEqual(result["type"], "username", value)
            self.assertTrue(spy.urls, value)  # platform checks were attempted

    def test_valid_ipv4_chosen_as_username_is_not_affected(self):
        spy = Spy()
        with mock.patch.object(httpx.AsyncClient, "send", spy):
            result = asyncio.run(lookups.investigate(
                "8.8.8.8", "username", lang="en"))
        self.assertEqual(result["type"], "username")

    def test_auto_detect_and_explicit_ip_behaviour_unchanged(self):
        spy = Spy()
        with mock.patch.object(httpx.AsyncClient, "send", spy):
            for kwargs in ({}, {"type_": "ip"}):
                with self.assertRaises(lookups.LookupError_):
                    asyncio.run(lookups.investigate(
                        "999.999.999.999", lang="en", **kwargs))
        self.assertEqual(spy.urls, [])


class ApiFlows(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        env = mock.patch.dict(os.environ, {
            "DATA_DIR": tempfile.mkdtemp(prefix="osint-fix11-")})
        env.start()
        cls.addClassCleanup(env.stop)
        db.init_db()
        auth.create_user("f11admin", "f11admin-password-123", "admin")
        cls.client = TestClient(main.app)
        cls.client.__enter__()
        cls.addClassCleanup(cls.client.__exit__, None, None, None)
        assert cls.client.post("/api/auth/login", json={
            "username": "f11admin",
            "password": "f11admin-password-123"}).status_code == 200
        cls.case_id = cls.client.post(
            "/api/cases", json={"title": "fix11"}).json()["id"]

    def setUp(self):
        self.spy = Spy()
        patcher = mock.patch.object(httpx.AsyncClient, "send", self.spy)
        patcher.start()
        self.addCleanup(patcher.stop)
        main._rate.clear()

    def stored(self):
        with db.connect() as conn:
            return conn.execute(
                "SELECT COUNT(*) FROM investigations").fetchone()[0]

    def post(self, url, header_lang="en", **body):
        main._rate.clear()
        return self.client.post(url, headers={"X-Lang": header_lang}, json=body)

    def test_ui_payloads_investigate_and_quick(self):
        # exactly what runInvestigation()/runQuick() send for the Username card
        before = self.stored()
        for url in ("/api/investigate", "/api/quick"):
            for value in MALFORMED:
                for lang, needle in (("en", ENGLISH), ("el", GREEK)):
                    r = self.post(url, lang, target=value, type="username",
                                  lang=lang, country="GR", profile="full",
                                  force=True)
                    self.assertEqual(r.status_code, 400, (url, value, r.text))
                    self.assertIn(needle, r.json()["detail"])
        self.assertEqual(self.spy.urls, [])
        self.assertEqual(self.stored(), before)

    def test_case_flows(self):
        before = self.stored()
        r = self.post("/api/investigate", target="999.999.999.999",
                      type="username", case_id=self.case_id, force=True)
        self.assertEqual(r.status_code, 400, r.text)
        r = self.post("/api/quick/save", target="999.999.999.999",
                      type="username", case_id=self.case_id)
        self.assertEqual(r.status_code, 400, r.text)
        self.assertEqual(self.spy.urls, [])
        self.assertEqual(self.stored(), before)

    def test_bulk_rows_are_rejected_individually(self):
        before = self.stored()
        r = self.post("/api/bulk", text=(
            "999.999.999.999,username\n256.1.1.1,username\nvalid.name1,username"),
            case_id=self.case_id, lang="en")
        self.assertEqual(r.status_code, 200, r.text)
        results = {row["target"]: row for row in r.json()["results"]}
        for bad in ("999.999.999.999", "256.1.1.1"):
            self.assertFalse(results[bad]["ok"], bad)
            self.assertIn(ENGLISH, results[bad]["error"])
        self.assertTrue(results["valid.name1"]["ok"])
        # no platform URL was requested for the rejected rows
        self.assertTrue(self.spy.urls)
        self.assertFalse([u for u in self.spy.urls if "999.999" in u
                          or "256.1.1.1" in u])
        self.assertEqual(self.stored(), before + 1)

    def test_bulk_greek_message(self):
        r = self.post("/api/bulk", "el", lang="el",
                      text="999.999.999.999,username")
        self.assertFalse(r.json()["results"][0]["ok"])
        self.assertIn(GREEK, r.json()["results"][0]["error"])
        self.assertEqual(self.spy.urls, [])

    def test_valid_usernames_still_work_through_the_api(self):
        for value in VALID:
            r = self.post("/api/investigate", target=value, type="username",
                          force=True)
            self.assertEqual(r.status_code, 200, (value, r.text))
            self.assertEqual(r.json()["type"], "username")

    def test_auto_detect_still_rejects_with_ip_message(self):
        r = self.post("/api/investigate", target="999.999.999.999")
        self.assertEqual(r.status_code, 400)
        self.assertEqual(r.json()["detail"], "Invalid IP address.")


if __name__ == "__main__":
    unittest.main()
