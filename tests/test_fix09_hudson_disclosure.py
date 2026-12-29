"""FIX-09 regression tests: Hudson Rock privacy disclosure.

For email/username/domain targets the application sends the target to
Hudson Rock Cavalier (a third party), also in the passive profile. The
result (and so every export) must say so, only when the call is made, and
the call must carry nothing but the target. The tests record the real
outbound requests so the disclosure is checked against actual behaviour."""
import html
import io
import os
import pathlib
import re
import tempfile
import unittest
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="osint-fix09-"))
os.environ.setdefault("AUTH_ENABLED", "true")
os.environ.setdefault("MONITORING_SCHEDULER", "false")

import httpx  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from pypdf import PdfReader  # noqa: E402

from app import auth, darkweb, db, i18n, main, modules  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent
JS = (ROOT / "static/app.js").read_text(encoding="utf-8")
HTML = (ROOT / "static/index.html").read_text(encoding="utf-8")
GREEK = re.compile(r"[\u0370-\u03ff]")
CASE_TITLE = "Secret-Case-Title-F9"
HUDSON_JSON = {"total": 2, "employees": 1, "users": 1,
               "stealers": [{"date_compromised": "2024-05-01T00:00:00",
                             "stealer_family": "Raccoon",
                             "operating_system": "Windows 10",
                             "computer_name": "VICTIM-PC",
                             "ip": "203.0.113.9",
                             "password": "hunter2",
                             "total_user_services": 3,
                             "total_corporate_services": 1}]}
DISCLOSURE_EN_START = "The investigation target (email, username or domain)"


def pdf_text(data):
    return "\n".join(p.extract_text() for p in PdfReader(io.BytesIO(data)).pages)


def flat(text):
    return re.sub(r"\s+", " ", html.unescape(text))


class HudsonDisclosure(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        env = mock.patch.dict(os.environ, {
            "DATA_DIR": tempfile.mkdtemp(prefix="osint-fix09-")})
        env.start()
        cls.addClassCleanup(env.stop)
        cls.requests = []
        cls.answer_hudson = False

        async def fake_send(client, request, *args, **kwargs):
            cls.requests.append(request)
            if cls.answer_hudson and "hudsonrock" in str(request.url):
                return httpx.Response(200, json=HUDSON_JSON, request=request)
            raise httpx.ConnectError("offline (test)", request=request)

        patcher = mock.patch.object(httpx.AsyncClient, "send", fake_send)
        patcher.start()
        cls.addClassCleanup(patcher.stop)
        main._rate.clear()
        db.init_db()
        auth.create_user("f9investigator", "f9investigator-pass-123", "admin")
        cls.client = TestClient(main.app)
        cls.client.__enter__()
        cls.addClassCleanup(cls.client.__exit__, None, None, None)
        assert cls.client.post("/api/auth/login", json={
            "username": "f9investigator",
            "password": "f9investigator-pass-123"}).status_code == 200
        cls.case_id = cls.client.post(
            "/api/cases", json={"title": CASE_TITLE}).json()["id"]

    def setUp(self):
        darkweb._CACHE.clear()
        darkweb._last_call = 0.0
        type(self).requests.clear()
        type(self).answer_hudson = False

    def investigate(self, target, profile="full", lang="en"):
        r = self.client.post("/api/investigate", json={
            "target": target, "profile": profile, "lang": lang,
            "case_id": self.case_id, "force": True})
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()

    def hudson_requests(self):
        return [q for q in self.requests if "hudsonrock" in str(q.url)]

    @staticmethod
    def disclosed(result):
        return [c for c in result.get("caveats", [])
                if "Hudson Rock Cavalier — a third party" in c
                or "Hudson Rock Cavalier — τρίτο μέρος" in c]

    # --- the disclosure matches what actually happens
    def test_target_is_disclosed_whenever_it_is_sent(self):
        cases = [("jane.doe@example.org", "full"), ("example.com", "full"),
                 ("f9_user_name", "full"), ("example.com", "passive"),
                 ("jane.doe@example.org", "passive")]
        for target, profile in cases:
            self.setUp()
            result = self.investigate(target, profile)["result"]
            self.assertEqual(len(self.hudson_requests()), 1, (target, profile))
            notes = self.disclosed(result)
            self.assertEqual(len(notes), 1, (target, profile))
            self.assertTrue(notes[0].startswith(DISCLOSURE_EN_START))
            self.assertIsNone(GREEK.search(notes[0]))

    def test_no_disclosure_when_nothing_is_sent(self):
        for target, profile in (("example.com", "fast"), ("8.8.8.8", "full"),
                                ("+302101234567", "full")):
            self.setUp()
            result = self.investigate(target, profile)["result"]
            self.assertEqual(self.hudson_requests(), [], (target, profile))
            self.assertEqual(self.disclosed(result), [], (target, profile))

    def test_no_disclosure_when_administrator_disabled_the_module(self):
        real = modules.is_enabled
        with mock.patch.object(
                modules, "is_enabled",
                lambda mid, *a, **k: False if mid == "hudsonrock_infostealer"
                else real(mid, *a, **k)):
            result = self.investigate("example.com")["result"]
        self.assertEqual(self.hudson_requests(), [])
        self.assertEqual(self.disclosed(result), [])

    def test_disclosure_is_recorded_on_success_as_well(self):
        type(self).answer_hudson = True
        result = self.investigate("jane.doe@example.org")["result"]
        self.assertEqual(len(self.disclosed(result)), 1)
        text = str(result["sections"])
        self.assertIn("Raccoon", text)

    def test_disclosure_names_no_target_or_case_data(self):
        result = self.investigate("jane.doe@example.org")["result"]
        note = self.disclosed(result)[0]
        for secret in ("jane.doe", "example.org", CASE_TITLE, "f9investigator"):
            self.assertNotIn(secret, note)

    # --- what the request carries: the target and nothing else
    def test_request_carries_only_the_target(self):
        self.investigate("jane.doe@example.org")
        (req,) = self.hudson_requests()
        self.assertEqual(req.url.host, "cavalier.hudsonrock.com")
        self.assertEqual(dict(req.url.params), {"email": "jane.doe@example.org"})
        everything = (str(req.url) + str(dict(req.headers))
                      + (req.content or b"").decode()).lower()
        for secret in (CASE_TITLE.lower(), "f9investigator", "cookie",
                       "authorization", str(self.case_id) + "&"):
            self.assertNotIn(secret, everything)
        self.assertEqual(req.method, "GET")

    def test_provider_credentials_and_machine_data_are_still_discarded(self):
        parsed = darkweb.parse_hudsonrock(HUDSON_JSON, "email")
        blob = str(parsed) + str(darkweb.hudsonrock_items(parsed))
        for leaked in ("hunter2", "VICTIM-PC", "203.0.113.9"):
            self.assertNotIn(leaked, blob)

    # --- exports and evidence
    def test_exports_carry_the_disclosure_once_in_every_format(self):
        # Stored results keep the language they were produced in (they are
        # not re-translated), so each language gets its own investigation.
        for lang, target, needle in (
                ("en", "jane.doe@example.org",
                 "Hudson Rock Cavalier — a third party"),
                ("el", "john.roe@example.org",
                 "Hudson Rock Cavalier — τρίτο μέρος")):
            inv = self.investigate(target, lang=lang)
            base = f"/api/investigations/{inv['id']}/export"
            pdf = self.client.get(f"{base}?format=pdf&lang={lang}").content
            texts = {"pdf": flat(pdf_text(pdf)),
                     "html": flat(self.client.get(
                         f"{base}?format=html&lang={lang}").text),
                     "txt": flat(self.client.get(
                         f"{base}?format=txt&lang={lang}").text),
                     "json": flat(self.client.get(
                         f"{base}?format=json&lang={lang}").text)}
            for fmt, text in texts.items():
                if fmt == "json":  # bilingual: *_en fields sit beside text
                    self.assertGreaterEqual(text.count(needle), 1, (lang, fmt))
                else:
                    self.assertEqual(text.count(needle), 1, (lang, fmt))

    def test_protected_exports_still_validate_and_keep_the_disclosure(self):
        inv = self.investigate("jane.doe@example.org")
        for protection in ("partial", "strict"):
            for fmt in ("html", "txt"):
                r = self.client.get(
                    f"/api/investigations/{inv['id']}/export?format={fmt}"
                    f"&lang=en&protection={protection}")
                self.assertEqual(r.status_code, 200, (protection, fmt, r.text[:150]))
                self.assertIn("a third party", flat(r.text))
                self.assertNotIn("jane.doe@example.org", r.text)

    def test_stored_evidence_hash_is_consistent_and_stored_in_greek(self):
        inv = self.investigate("example.com", lang="el")
        stored = self.client.get(f"/api/investigations/{inv['id']}").json()
        self.assertEqual(db.canonical_hash(stored["result"]), stored["sha256"])
        self.assertEqual(
            stored["result"]["caveats"].count(
                darkweb.THIRD_PARTY_DISCLOSURE_EL), 1)

    # --- localization and UI
    def test_english_translation_exists_and_is_complete(self):
        en = i18n.translate_text(darkweb.THIRD_PARTY_DISCLOSURE_EL, "en")
        self.assertTrue(en.startswith(DISCLOSURE_EN_START))
        self.assertIsNone(GREEK.search(en))
        self.assertIn("IP address", en)

    def test_ui_notice_exists_in_both_languages_and_in_the_page(self):
        keys = re.findall(r"^    third_party_notice: \"(.*)\",$", JS, re.M)
        self.assertEqual(len(keys), 2)
        el, en = keys
        self.assertIn("Hudson Rock", el)
        self.assertIn("τρίτο μέρος", el)
        self.assertIn("Hudson Rock", en)
        self.assertIn("third party", en)
        self.assertIn("No contact with the target", en)
        self.assertIsNone(GREEK.search(en))
        tag = re.search(r'<p[^>]*id="third_party_note"[^>]*>(.*?)</p>', HTML)
        self.assertIsNotNone(tag)
        self.assertIn('data-i18n="third_party_notice"', tag.group(0))
        self.assertEqual(html.unescape(tag.group(1)), el)  # default text = EL

    def test_existing_hudson_texts_now_state_the_target_is_sent(self):
        for key in ("darkweb_run_note", "darkweb_src_hudson"):
            texts = re.findall(rf"^    {key}: \"(.*)\",$", JS, re.M)
            self.assertEqual(len(texts), 2, key)
            self.assertIn("Hudson Rock", texts[0])
            self.assertTrue("τρίτο μέρος" in texts[0] or "αποστέλλεται" in texts[0])
            self.assertTrue("sent" in texts[1])
            self.assertIsNone(GREEK.search(texts[1]))
            page = re.search(rf'data-i18n="{key}">(.*?)</', HTML).group(1)
            self.assertEqual(page, texts[0], key)

    def test_module_description_already_discloses_and_is_unchanged(self):
        desc = modules.MODULE_BY_ID["hudsonrock_infostealer"]
        self.assertIn("αποστέλλεται στην Hudson Rock", desc["desc_el"]
                      if "desc_el" in desc else str(desc))


if __name__ == "__main__":
    unittest.main()
