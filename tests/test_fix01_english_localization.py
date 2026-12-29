"""FIX-01 regression tests: English mode must not leak Greek.

Deterministic: every outbound HTTP call is replaced by a connection error
(offline/«fail» path), so only locally generated text is checked. Greek
mode, canonical Greek enumerations and API-contract tokens stay unchanged.
"""
import asyncio
import collections
import html.parser
import io
import json
import os
import pathlib
import re
import subprocess
import tempfile
import time
import unittest
import zipfile

_TMP = tempfile.mkdtemp(prefix="osint-fix01-")
os.environ.setdefault("DATA_DIR", _TMP)
os.environ.setdefault("AUTH_ENABLED", "true")
os.environ.setdefault("MONITORING_SCHEDULER", "false")

import httpx  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app import auth, db, i18n, lookups, main, reports, workspace  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent
GREEK = re.compile(r"[\u0370-\u03ff\u1f00-\u1fff]")
# Intentional Greek in English mode: names of Greek registries/portals and
# the API-contract confirmation phrase.
ALLOWED = ("ΚΑΘΑΡΙΣΜΟΣ", "ΓΕΜΗ", "Διαύγεια")

TARGETS = [
    ("domain", "example.com"), ("phone", "+30 2101234567"),
    ("iban", "GR16 0110 1250 0000 0001 2300 695"),
    ("username", "john.doe42"),
    ("wallet", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"),
    ("person", "John Smith"), ("email", "jane@example.com"),
    ("ip", "8.8.8.8"), ("url", "https://example.com/"),
    ("company", "Acme Ltd"), ("taxid", "094019245"),
    ("plate", "ABC-1234"), ("hash", "a" * 32),
    ("onion", "expyuzz4wqqyqhjn.onion"),
]


async def _offline(self, request, **kwargs):
    raise httpx.ConnectError("offline (test)", request=request)


def greek_strings(obj, path="", skip=("result_i18n", "target", "url")):
    """Yield (path, text) for Greek text, ignoring user data and URLs."""
    if isinstance(obj, str):
        text = obj
        for token in ALLOWED:
            text = text.replace(token, "")
        if GREEK.search(text):
            yield path, obj
    elif isinstance(obj, dict):
        for key, value in obj.items():
            if key in skip:
                continue
            yield from greek_strings(value, f"{path}/{key}", skip)
    elif isinstance(obj, list):
        for index, value in enumerate(obj):
            yield from greek_strings(value, f"{path}[{index}]", skip)


class _Offline:
    def setUp(self):
        patcher = unittest.mock.patch.object(
            httpx.AsyncClient, "send", _offline)
        patcher.start()
        self.addCleanup(patcher.stop)


import unittest.mock  # noqa: E402


class InvestigationResultsEnglish(_Offline, unittest.TestCase):
    def investigate(self, type_, target, lang):
        result = asyncio.run(lookups.investigate(target, type_, lang=lang))
        result.pop("result_i18n", None)
        return result

    def test_no_greek_for_any_target_type(self):
        leaks = []
        for type_, target in TARGETS:
            result = self.investigate(type_, target, "en")
            leaks += [(type_, p, s[:80]) for p, s in greek_strings(result)]
        self.assertEqual(leaks, [])

    def test_stored_greek_result_translates_completely(self):
        leaks = []
        for type_, target in TARGETS:
            greek = self.investigate(type_, target, "el")
            shown = i18n.translate_result(greek, "en")
            leaks += [(type_, p, s[:80]) for p, s in greek_strings(shown)]
        self.assertEqual(leaks, [])

    def test_greek_mode_unchanged(self):
        result = self.investigate("iban", "GR16 0110 1250 0000 0001 2300 695", "el")
        self.assertTrue(list(greek_strings(result)))
        self.assertEqual(result["lang"], "el")

    def test_translation_does_not_mutate_stored_result(self):
        greek = self.investigate("domain", "example.com", "el")
        before = json.dumps(greek, sort_keys=True)
        i18n.translate_result(greek, "en")
        self.assertEqual(json.dumps(greek, sort_keys=True), before)

    def test_provider_and_entity_reason_are_translated(self):
        result = {"summary": "", "sections": [{"title": "t", "items": [
            {"label": "Τηλέφωνο", "value": "x",
             "provider": "Δημόσια API προφίλ (GitLab/Keybase/Hacker News/Mastodon/Chess.com)"}]}],
            "entities": [{"type": "email", "value": "a@b.c",
                          "reason": "Αναφορά, όχι επιβεβαιωμένο εύρημα: χρειάζεται διασταύρωση και νομική βάση."}]}
        shown = i18n.translate_result(result, "en")
        self.assertEqual(list(greek_strings(shown)), [])

    def test_scan_summary_uses_module_tables_not_string_matching(self):
        result = self.investigate("domain", "example.com", "el")
        shown = i18n.translate_result(result, "en")
        self.assertEqual(shown["scan"]["profile_name"], "Full")
        self.assertTrue(all(GREEK.search(m["name"]) is None
                            for m in shown["scan"]["modules_used"]))
        # Stored evidence keeps the original language.
        self.assertEqual(result["scan"]["profile_name"], "Πλήρες")

    def test_dork_labels_use_english_terms_but_keep_urls(self):
        result = self.investigate("email", "jane@example.com", "el")
        shown = i18n.translate_result(result, "en")
        labels = [link["label"] for sec in shown["sections"]
                  for link in sec.get("links", [])
                  if link["label"].startswith("Google dork")]
        self.assertTrue(labels)
        self.assertTrue(all(GREEK.search(l) is None for l in labels))
        self.assertTrue(any("for sale" in l for l in labels))


class TranslatorBehaviour(unittest.TestCase):
    def test_bare_common_words_are_not_substituted_inside_greek_text(self):
        out = i18n.translate_text("θέλει χειροκίνητο έλεγχο από όχι δημόσια", "en")
        self.assertNotRegex(out, r"θέλει .*\b(no|by|public)\b.*θέλει")
        # No half-translated hybrids: the sentence is untouched or complete.
        for word in ("manual check — θέλει", "no username"):
            self.assertNotIn(word, out)

    def test_exact_bare_words_still_translate(self):
        self.assertEqual(i18n.translate_text("Τηλέφωνο", "en"), "Phone")
        self.assertEqual(i18n.translate_text("Τηλέφωνο", "el"), "Τηλέφωνο")

    def test_user_text_containing_common_words_is_untouched(self):
        note = "Ο Γιάννης κάλεσε από το γραφείο, όχι από το σπίτι"
        self.assertEqual(i18n.translate_text(note, "el"), note)

    def test_phone_region_is_english_and_not_duplicated(self):
        with unittest.mock.patch.object(httpx.AsyncClient, "send", _offline):
            result = asyncio.run(lookups.investigate(
                "+30 2101234567", "phone", lang="en"))
        result.pop("result_i18n", None)
        self.assertNotIn("Greece (Greece)",
                         json.dumps(result, ensure_ascii=False))
        self.assertEqual(list(greek_strings(result)), [])

    def test_composite_segments_are_translated_individually(self):
        out = i18n.translate_text("εξερχόμενη 1.5 ETH · προς 0xab…cd", "en")
        self.assertEqual(out, "outgoing 1.5 ETH · to 0xab…cd")


class _AdminClient(_Offline):
    @classmethod
    def setUpClass(cls):
        cls._env = unittest.mock.patch.dict(os.environ, {"DATA_DIR": tempfile.mkdtemp(prefix="osint-fix01-")})
        cls._env.start()
        cls.addClassCleanup(cls._env.stop)
        main._rate.clear()
        db.init_db()
        try:
            auth.create_user("fix01admin", "fix01-admin-password", "admin")
        except Exception:  # already created by a previous test class run
            pass
        cls.client = TestClient(main.app)
        cls.client.__enter__()
        cls.client.post("/api/auth/login", json={
            "username": "fix01admin", "password": "fix01-admin-password"})
        cls.en = {"X-Lang": "en"}

    @classmethod
    def tearDownClass(cls):
        cls.client.__exit__(None, None, None)

    def get(self, url, **kw):
        return self.client.get(url, headers=self.en, **kw)


class ApiEnglishMode(_AdminClient, unittest.TestCase):
    def test_backend_error_messages_are_english(self):
        for url, method, body in (
                ("/api/cases/99999", "get", None),
                ("/api/investigations/99999", "get", None),
                ("/api/admin/clear-all", "post", {"confirm": "x"})):
            r = getattr(self.client, method)(
                url, headers=self.en, **({"json": body} if body else {}))
            self.assertGreaterEqual(r.status_code, 400)
            self.assertEqual(list(greek_strings(r.json())), [], url)
        # The API-contract confirmation phrase is quoted verbatim.
        r = self.client.post("/api/admin/clear-all", json={"confirm": "x"},
                             headers=self.en)
        self.assertIn("ΚΑΘΑΡΙΣΜΟΣ", json.dumps(r.json(), ensure_ascii=False))

    def test_protection_refusal_message_is_english_by_default(self):
        # Previously the default-language response mixed English and Greek.
        with db.connect() as conn:
            inv_id = conn.execute(
                "INSERT INTO investigations (target, type, confidence, "
                "result_json, sources_json, sha256, created_by, created_at, "
                "pinned) VALUES (?,?,?,?,?,?,?,?,?)",
                ("example.com", "domain", "ανεπιβεβαίωτο",
                 '{"summary":"demo","sections":[]}', "[]", "a" * 64,
                 "fix01admin", db.utcnow(), 1)).lastrowid
        r = self.client.delete(f"/api/investigations/{inv_id}", headers=self.en)
        self.assertEqual(r.status_code, 409, r.text)
        self.assertIn("pinned", r.json()["detail"])
        self.assertEqual(list(greek_strings(r.json())), [])

    def test_audit_is_translated_for_display_only(self):
        db.audit("fix01admin", "case_create", details="Δημιουργία υπόθεσης: Test")
        shown = self.get("/api/audit").json()
        rows = shown if isinstance(shown, list) else shown.get("items", [])
        self.assertEqual(list(greek_strings(rows)), [])
        greek = self.client.get("/api/audit", headers={"X-Lang": "el"}).json()
        greek_rows = greek if isinstance(greek, list) else greek.get("items", [])
        self.assertTrue(any(GREEK.search(r.get("details", "")) for r in greek_rows))
        with db.connect() as conn:  # stored row is untouched
            stored = conn.execute(
                "SELECT details FROM audit_log WHERE details LIKE ?",
                ("Δημιουργία υπόθεσης: Test%",)).fetchone()
        self.assertIsNotNone(stored)

    def test_demo_case_in_english(self):
        r = self.client.post("/api/cases/demo?lang=en", headers=self.en)
        self.assertEqual(r.status_code, 200, r.text)
        cid = r.json().get("id") or r.json().get("case", {}).get("id")
        detail = self.get(f"/api/cases/{cid}").json()
        self.assertEqual(list(greek_strings(
            detail, skip=("result_i18n", "target", "url", "status",
                          "priority", "confidence", "relation",
                          "relations", "audit"))), [])
        for fmt in ("html", "txt"):
            rep = self.get(f"/api/cases/{cid}/report?format={fmt}&lang=en")
            self.assertEqual(rep.status_code, 200, fmt)
        for inv in main.case_investigations(cid):
            self.assertTrue(all(isinstance(s, str) for s in inv["sources"]))

    def test_exports_of_greek_stored_investigation_are_english(self):
        case = self.client.post("/api/cases", headers=self.en,
                                json={"title": "Fix01 export", "lang": "en"}).json()
        cid = case["id"]
        for type_, target in (("iban", "GR16 0110 1250 0000 0001 2300 695"),
                              ("domain", "example.com"),
                              ("wallet", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa")):
            r = self.client.post("/api/investigate", headers=self.en, json={
                "target": target, "type": type_, "case_id": cid,
                "lang": "el", "force": True})
            self.assertEqual(r.status_code, 200, r.text)
        for fmt in ("html", "txt", "dossier"):
            rep = self.get(f"/api/cases/{cid}/report?format={fmt}&lang=en"
                           "&protection=standard")
            self.assertEqual(rep.status_code, 200, fmt)
            body = rep.text
            for token in ALLOWED:
                body = body.replace(token, "")
            # Search URLs may carry Greek keywords (external query data).
            body = re.sub(r"https?://\S+", "", body)
            self.assertIsNone(GREEK.search(body), (fmt, GREEK.findall(body)[:10]))
        # The machine-readable evidence record is not rewritten.
        raw = self.get(f"/api/cases/{cid}/report?format=json&lang=en").text
        self.assertTrue(GREEK.search(raw))
        for endpoint in ("map", "timeline"):
            self.assertEqual(list(greek_strings(
                self.get(f"/api/cases/{cid}/{endpoint}").json(),
                skip=("result_i18n", "target", "url", "kind"))), [], endpoint)


class FrontendStatic(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.html = (ROOT / "static/index.html").read_text(encoding="utf-8")
        cls.js = (ROOT / "static/app.js").read_text(encoding="utf-8")

    def tables(self):
        script = (
            "const fs=require('fs');const src=fs.readFileSync("
            f"{json.dumps(str(ROOT / 'static/app.js'))},'utf8');"
            "const m=src.match(/const I18N = (\\{[\\s\\S]*?\\n\\});/);"
            "const I=eval('('+m[1]+')');"
            "console.log(JSON.stringify({el:I.el,en:I.en}));")
        out = subprocess.run(["node"], input=script, capture_output=True,
                             text=True, encoding="utf-8", check=True).stdout
        return json.loads(out)

    def test_i18n_tables_have_full_parity(self):
        try:
            tables = self.tables()
        except (FileNotFoundError, subprocess.CalledProcessError):
            self.skipTest("node not available or I18N not evaluable")
        self.assertEqual(set(tables["el"]), set(tables["en"]))
        greek_in_en = {k for k, v in tables["en"].items() if GREEK.search(v)}
        # Contract phrases only.
        self.assertTrue(all("ΚΑΘΑΡΙΣΜΟΣ" in tables["en"][k]
                            for k in greek_in_en), greek_in_en)

    def test_initial_title_is_english(self):
        title = re.search(r"<title>(.*?)</title>", self.html).group(1)
        self.assertEqual(title, "OSINT Investigator — Investigation Tool")

    def test_greek_attributes_have_i18n_hooks(self):
        problems = []

        class Parser(html.parser.HTMLParser):
            def handle_starttag(self, tag, attrs):
                a = dict(attrs)
                for attr, hook in (("alt", "data-i18n-alt"),
                                   ("aria-label", "data-i18n-aria"),
                                   ("title", "data-i18n-title")):
                    if GREEK.search(a.get(attr) or "") and hook not in a:
                        problems.append((tag, a.get("id"), attr))

        Parser().feed(self.html)
        # The reverse-photo preview alt is set in applyStaticI18n().
        problems = [p for p in problems if p[1] != "rphoto_preview"]
        self.assertEqual(problems, [])

    def test_plate_country_options_and_examples_are_translatable(self):
        select = re.search(r'<select id="plate_country".*?</select>',
                           self.html, re.S).group(0)
        options = re.findall(r"<option [^>]*>", select)
        self.assertGreaterEqual(len(options), 20)
        self.assertTrue(all("data-i18n=" in o for o in options))
        for key in ("example_company", "example_plate", "example_taxid",
                    "logo_alt", "account_label", "appversion_title"):
            self.assertEqual(self.js.count(f"    {key}:"), 2, key)
        self.assertIn("data-i18n-aria", self.js)
        self.assertIn("data-i18n-alt", self.js)


class ExportLocalization(unittest.TestCase):
    def test_english_export_translates_copies_only(self):
        greek = {"id": 1, "type": "domain", "target": "example.com",
                 "result": {"lang": "el", "summary": "Εξερχόμενη επικύρωση",
                            "sections": [], "caveats": ["Τοπικά"]},
                 "sources": ["Επικύρωση μορφής/checksum (τοπικά)"]}
        inv, audit = reports._localize_for_export(
            [greek], [{"details": "Δημιουργία υπόθεσης: Test"}], "en")
        self.assertEqual(greek["result"]["lang"], "el")
        self.assertTrue(GREEK.search(greek["sources"][0]))
        self.assertIsNone(GREEK.search(json.dumps(inv[0]["sources"],
                                                  ensure_ascii=False)))
        self.assertIsNone(GREEK.search(audit[0]["details"]))
        same, _ = reports._localize_for_export([greek], [], "el")
        self.assertIs(same[0], greek)


class SourceDataFidelity(unittest.TestCase):
    """English display copies must not alter names, titles or user text."""

    COMPANY = "ΔΙΑΝΟΜΕΣ Ελλάδα Α.Ε. Θεσσαλονίκη"
    PAGE = "Νέα από την Αθήνα και την Ελλάδα"

    def test_greek_text_of_a_source_is_kept_whole(self):
        for text in (self.COMPANY, self.PAGE):
            self.assertEqual(i18n.translate_text(text, "en"), text)
        self.assertEqual(
            i18n.translate_text(f"Δημιουργία υπόθεσης: {self.PAGE}", "en"),
            f"Case created: {self.PAGE}")

    def test_english_report_quotes_source_values_verbatim(self):
        items = [{"label": "Επωνυμία", "value": self.COMPANY},
                 {"label": "Τίτλος σελίδας", "value": "Ελλάδα"},
                 {"label": "Χώρα", "value": "Ελλάδα"}]
        inv = {"id": 1, "type": "taxid", "target": "094019245",
               "confidence": "πιθανό", "created_at": db.utcnow(),
               "created_by": "x", "sha256": "a" * 64, "sources": [],
               "result": {"lang": "el", "summary": self.COMPANY,
                          "sections": [{"title": "Στοιχεία", "items": items,
                                        "links": []}]}}
        case = {"id": 1, "title": "T", "status": "ανοικτή",
                "created_at": db.utcnow(), "created_by": "x"}
        text = reports.report_txt(case, [inv], [], [], lang="en")
        self.assertIn(f"Registered name: {self.COMPANY}", text)
        self.assertIn("Page title: Ελλάδα", text)
        self.assertIn("Country: Greece", text)


class ResultsStoredBeforeFix01(unittest.TestCase):
    def test_mixed_language_forms_are_shown_in_english(self):
        stored = {"lang": "en", "summary": "DNS ονόματα by πιστοποιητικά (8)",
                  "sections": [{"title": "Φήμη (Pulsedive)", "links": [],
                                "items": [{"label": "Ισχύς πιστοποιητικών",
                                           "value": "x"}]}]}
        before = json.dumps(stored, ensure_ascii=False)
        shown = i18n.display_result(stored, "en")
        self.assertEqual(shown["summary"], "DNS names from certificates (8)")
        self.assertEqual(list(greek_strings(shown)), [])
        self.assertEqual(json.dumps(stored, ensure_ascii=False), before)
        self.assertIs(i18n.display_result(stored, "el"), stored)

    def test_clean_english_result_is_returned_as_is(self):
        stored = {"lang": "en", "summary": "All good", "sections": []}
        self.assertIs(i18n.display_result(stored, "en"), stored)


class MachineReadableExports(_AdminClient, unittest.TestCase):
    """JSON report and ZIP manifest: canonical values plus English text."""

    def export(self, lang):
        cid = self.client.post("/api/cases", headers=self.en, json={
            "title": "Fix01 json", "lang": "en"}).json()["id"]
        r = self.client.post("/api/investigate", headers=self.en, json={
            "target": "example.com", "type": "domain", "case_id": cid,
            "lang": "en", "force": True})
        self.assertEqual(r.status_code, 200, r.text)
        self.get(f"/api/cases/{cid}/report?format=json&lang={lang}")
        report = self.get(
            f"/api/cases/{cid}/report?format=json&lang={lang}").json()
        archive = self.get(f"/api/cases/{cid}/export.zip?lang={lang}")
        self.assertEqual(archive.status_code, 200)
        with zipfile.ZipFile(io.BytesIO(archive.content)) as zf:
            manifest = json.loads(zf.read("manifest.json"))
        return report, manifest

    def test_english_export_adds_english_fields(self):
        report, manifest = self.export("en")
        for case in (report["case"], manifest["case"]):
            self.assertEqual((case["status"], case["status_en"]),
                             ("ανοικτή", "open"))
            self.assertEqual((case["priority"], case["priority_en"]),
                             ("κανονική", "normal"))
        inv = report["investigations"][0]
        self.assertEqual((inv["confidence"], inv["confidence_en"]),
                         ("ανεπιβεβαίωτο", "unverified"))
        self.assertEqual(db.canonical_hash(inv["result"]), inv["sha256"])
        for rows in (report["audit_log"],
                     manifest["audit_summary"]["audit_log"]):
            greek = [r for r in rows if GREEK.search(r.get("details") or "")]
            self.assertTrue(greek)
            for row in greek:
                self.assertIsNone(GREEK.search(row["details_en"]), row)

    def test_greek_export_has_no_extra_fields(self):
        for payload in self.export("el"):
            self.assertNotIn("_en\"", json.dumps(payload))

    def test_middleware_refusals_follow_the_language(self):
        for lang, word in (("en", "limit"), ("el", "όριο")):
            r = self.client.post(
                "/api/cases", content=b"x",
                headers={"X-Lang": lang, "Content-Length": str(9 << 20)})
            self.assertEqual(r.status_code, 413)
            self.assertIn(word, r.json()["detail"])
        with unittest.mock.patch.dict(main._rate, {
                "api:testclient": collections.deque([time.time()] * 600)}):
            r = self.client.post("/api/cases", headers=self.en, json={})
        self.assertEqual(r.status_code, 429)
        self.assertIsNone(GREEK.search(r.json()["detail"]))


if __name__ == "__main__":
    unittest.main()
