"""FIX-12 regression tests: Greek text that was left in English mode.

Only tool-generated text is translated; user and source data stay verbatim.
Machine-readable exports keep the canonical Greek values and add <field>_en.
Greek search terms inside search links are intentional (allow-listed)."""
import csv
import io
import json
import os
import pathlib
import re
import tempfile
import unittest
import zipfile
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="osint-fix12-"))
os.environ.setdefault("AUTH_ENABLED", "true")
os.environ.setdefault("MONITORING_SCHEDULER", "false")

import httpx  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from PIL import Image  # noqa: E402
from pypdf import PdfReader  # noqa: E402

from app import auth, collab, db, i18n, main  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent
GREEK = re.compile(r"[\u0370-\u03ff\u1f00-\u1fff]+")
# Greek words that are intentionally part of search links (never translated).
SEARCH_TERMS = {"αγγελία", "πωλείται", "ενοικιάζεται"}
CANON = ("ανοικτή", "ανοιχτή", "κανονική", "ανεπιβεβαίωτο")


async def _offline(self, request, *args, **kwargs):
    raise httpx.ConnectError("offline (test)", request=request)


def pdf_text(data):
    return "\n".join(p.extract_text() for p in PdfReader(io.BytesIO(data)).pages)


def greek_tokens(text):
    return set(GREEK.findall(text)) - SEARCH_TERMS


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        env = mock.patch.dict(os.environ, {
            "DATA_DIR": tempfile.mkdtemp(prefix="osint-fix12-")})
        env.start()
        cls.addClassCleanup(env.stop)
        patcher = mock.patch.object(httpx.AsyncClient, "send", _offline)
        patcher.start()
        cls.addClassCleanup(patcher.stop)
        db.init_db()
        auth.create_user("f12admin", "f12admin-password-123", "admin")
        cls.client = TestClient(main.app)
        cls.client.__enter__()
        cls.addClassCleanup(cls.client.__exit__, None, None, None)
        assert cls.client.post("/api/auth/login", json={
            "username": "f12admin",
            "password": "f12admin-password-123"}).status_code == 200
        cls.case_id = cls.client.post(
            "/api/cases", json={"title": "Case A"}).json()["id"]
        # created in GREEK: stored Greek results viewed in English mode
        cls.email_el = cls.investigate("jane@example.com", "el", cls.case_id)
        cls.user_el = cls.investigate("john.doe42", "el", None)
        cls.greek_target = cls.investigate("Παπαδόπουλος", "el", None)
        buf = io.BytesIO()
        Image.new("RGB", (8, 8), (1, 2, 3)).save(buf, "PNG")
        main._rate.clear()
        r = cls.client.post("/api/image", files={
            "file": ("a.png", buf.getvalue(), "image/png")},
            data={"lang": "el", "case_id": str(cls.case_id)})
        assert r.status_code == 200, r.text
        cls.image_id = r.json()["id"]

    @classmethod
    def investigate(cls, target, lang, case_id):
        main._rate.clear()
        body = {"target": target, "force": True, "lang": lang}
        if case_id is not None:
            body["case_id"] = case_id
        r = cls.client.post("/api/investigate", json=body)
        assert r.status_code == 200, (target, r.text)
        return r.json()["id"]

    def get(self, url):
        main._rate.clear()
        return self.client.get(url)


class StoredGreekShownInEnglish(Base):
    def test_no_gps_and_linked_social_translate(self):
        for greek, english in (
                ("PNG 8×8 · χωρίς GPS", "PNG 8×8 · no GPS"),
                ("χωρίς GPS", "no GPS"),
                ("example.com · Ιδιωτικό/εταιρικό domain (πιθανό) · MX: όχι "
                 "· συνδεδεμένα social: 0", None)):
            shown = i18n.translate_text(greek, "en")
            if english:
                self.assertEqual(shown, english)
            self.assertFalse(GREEK.search(shown), shown)
            self.assertEqual(i18n.translate_text(greek, "el"), greek)

    def test_gallery_subtitle_follows_the_ui_language(self):
        en = self.get(f"/api/cases/{self.case_id}/gallery?lang=en").json()
        el = self.get(f"/api/cases/{self.case_id}/gallery?lang=el").json()
        image_en = [i for i in en["items"] if "GPS" in (i.get("subtitle") or "")]
        image_el = [i for i in el["items"] if "GPS" in (i.get("subtitle") or "")]
        self.assertEqual([i["subtitle"] for i in image_en], ["PNG 8×8 · no GPS"])
        self.assertEqual([i["subtitle"] for i in image_el], ["PNG 8×8 · χωρίς GPS"])
        self.assertFalse(greek_tokens(json.dumps(en, ensure_ascii=False)))

    def test_stored_record_is_not_rewritten(self):
        before = self.get(f"/api/investigations/{self.image_id}").json()
        self.get(f"/api/cases/{self.case_id}/gallery?lang=en")
        after = self.get(f"/api/investigations/{self.image_id}").json()
        self.assertEqual(before["result"]["summary"], "PNG 8×8 · χωρίς GPS")
        self.assertEqual(before["result"], after["result"])
        self.assertEqual(before["sha256"], after["sha256"])

    def test_english_variant_of_stored_email_summary_has_no_greek(self):
        inv = self.get(f"/api/investigations/{self.email_el}?lang=en").json()
        summary = inv["result_i18n"]["en"]["summary"]
        self.assertIn("linked social: 0", summary)
        self.assertFalse(GREEK.search(summary), summary)
        self.assertIn("συνδεδεμένα social", inv["result"]["summary"])  # stored

    def test_history_lists_use_the_displayed_variant(self):
        js = (ROOT / "static" / "app.js").read_text(encoding="utf-8")
        self.assertNotIn("inv.result.summary", js)
        self.assertGreaterEqual(js.count("displayResult(inv).summary"), 3)


class ExportsInEnglish(Base):
    def case_less(self, fmt, lang="en", inv=None, protection="standard"):
        return self.get(f"/api/investigations/{inv or self.user_el}/export?"
                        f"format={fmt}&lang={lang}&protection={protection}")

    def test_auto_case_title_in_txt_html_pdf_and_pdf_metadata(self):
        for protection in ("standard", "partial"):
            txt = self.case_less("txt", protection=protection).text
            html = self.case_less("html", protection=protection).text
            pdf = self.case_less("pdf", protection=protection)
            self.assertIn("Investigation #", txt)
            self.assertIn("Investigation #", html)
            self.assertNotIn("Έρευνα", txt)
            self.assertNotIn("Έρευνα", html)
            self.assertEqual(greek_tokens(txt), set(), protection)
            self.assertNotIn("Έρευνα", pdf_text(pdf.content))
            title = PdfReader(io.BytesIO(pdf.content)).metadata.get("/Title")
            self.assertTrue(title.startswith("Case report — Investigation #"), title)
            self.assertFalse(GREEK.search(title), title)

    def test_json_keeps_canonical_greek_and_adds_title_en(self):
        data = self.case_less("json").json()
        self.assertTrue(data["case"]["title"].startswith("Έρευνα #"))
        self.assertTrue(data["case"]["title_en"].startswith("Investigation #"))
        self.assertEqual(data["case"]["status"], "ανοιχτή")
        self.assertEqual(data["case"]["status_en"], "open")
        inv = data["investigations"][0]
        self.assertEqual(inv["confidence"], "ανεπιβεβαίωτο")
        self.assertEqual(inv["confidence_en"], "unverified")

    def test_greek_mode_is_unchanged(self):
        txt = self.case_less("txt", lang="el").text
        self.assertIn("Έρευνα #", txt)
        self.assertNotIn("Investigation #", txt)
        data = self.case_less("json", lang="el").json()
        self.assertTrue(data["case"]["title"].startswith("Έρευνα #"))
        self.assertNotIn("title_en", data["case"])
        self.assertNotIn("status_en", data["case"])

    def test_greek_target_and_user_case_titles_stay_verbatim(self):
        txt = self.case_less("txt", inv=self.greek_target).text
        self.assertIn("Investigation #", txt)
        self.assertIn("Παπαδόπουλος", txt)
        # a user's own case title (id > 0) is never translated, even if it
        # looks like the tool-made one
        self.assertIsNone(i18n.auto_case_title_en(
            {"id": 7, "title": "Έρευνα #5 — κάτι"}))
        cid = self.client.post("/api/cases", json={
            "title": "Έρευνα #5 — δική μου"}).json()["id"]
        txt = self.get(f"/api/cases/{cid}/report?format=txt&lang=en").text
        self.assertIn("Έρευνα #5 — δική μου", txt)

    def test_english_exports_only_keep_search_terms(self):
        leaks = {}
        for fmt in ("txt", "html"):
            leaks[f"inv-{fmt}"] = greek_tokens(self.case_less(fmt).text)
        leaks["inv-pdf"] = greek_tokens(pdf_text(self.case_less("pdf").content))
        for fmt in ("txt", "html", "dossier"):
            leaks[f"case-{fmt}"] = greek_tokens(self.get(
                f"/api/cases/{self.case_id}/report?format={fmt}&lang=en").text)
        leaks["case-pdf"] = greek_tokens(pdf_text(self.get(
            f"/api/cases/{self.case_id}/report?format=pdf&lang=en").content))
        self.assertEqual({k: v for k, v in leaks.items() if v}, {})

    def test_json_and_zip_manifest_add_en_next_to_canonical_values(self):
        def check(obj, where):
            problems = []

            def walk(v, path):
                if isinstance(v, dict):
                    for k, x in v.items():
                        if k in ("status", "priority", "confidence") \
                                and isinstance(x, str) and GREEK.search(x):
                            if f"{k}_en" not in v:
                                problems.append(f"{where}{path}/{k}")
                        walk(x, f"{path}/{k}")
                elif isinstance(v, list):
                    for n, x in enumerate(v):
                        walk(x, f"{path}[{n}]")
            walk(obj, "")
            return problems
        report = self.get(
            f"/api/cases/{self.case_id}/report?format=json&lang=en").json()
        zf = zipfile.ZipFile(io.BytesIO(self.get(
            f"/api/cases/{self.case_id}/export.zip?lang=en").content))
        manifest = json.loads(zf.read("manifest.json"))
        self.assertEqual(check(report, "report"), [])
        self.assertEqual(check(manifest, "manifest"), [])
        self.assertEqual(manifest["case"]["status"], "ανοικτή")
        self.assertEqual(manifest["case"]["status_en"], "open")
        self.assertEqual(manifest["case"]["priority_en"], "normal")

    def test_stix_adds_english_confidence_and_keeps_greek(self):
        en = self.get(f"/api/cases/{self.case_id}/export/stix?lang=en").json()
        ents = [o for o in en["objects"] if "x_osint_confidence" in o]
        self.assertTrue(ents)
        for obj in ents:
            self.assertEqual(obj["x_osint_confidence"], "ανεπιβεβαίωτο")
            self.assertEqual(obj["x_osint_confidence_en"], "unverified")
        el = self.get(f"/api/cases/{self.case_id}/export/stix?lang=el").json()
        self.assertFalse([o for o in el["objects"]
                          if "x_osint_confidence_en" in o])
        # the importer still reads the canonical value
        parsed = collab.parse_stix(en)
        self.assertTrue(all(e["confidence"] == "ανεπιβεβαίωτο"
                            for e in parsed["entities"]))

    def test_csv_adds_english_columns_and_still_imports(self):
        en = self.get(f"/api/cases/{self.case_id}/export/csv?lang=en").text
        rows = list(csv.DictReader(io.StringIO(en)))
        self.assertTrue(rows)
        self.assertEqual(list(rows[0])[-2:], ["relation_en", "confidence_en"])
        self.assertEqual({r["confidence"] for r in rows}, {"ανεπιβεβαίωτο"})
        self.assertEqual({r["confidence_en"] for r in rows}, {"unverified"})
        parsed = collab.parse_csv(en)
        importable = [r for r in rows if r["type"] in collab.ENTITY_TYPES]
        self.assertTrue(importable)
        # (non-entity rows such as "image" were never importable: not ours)
        self.assertEqual(len(parsed["entities"]), len(importable))
        self.assertTrue(all(e["confidence"] == "ανεπιβεβαίωτο"
                            for e in parsed["entities"]))
        el = self.get(f"/api/cases/{self.case_id}/export/csv?lang=el").text
        self.assertEqual(next(csv.reader(io.StringIO(el))),
                         ["type", "value", "relation", "confidence", "note",
                          "redacted", "protection"])

    def test_protected_csv_and_stix_still_work_in_english(self):
        for protection in ("partial", "strict"):
            for kind in ("csv", "stix"):
                r = self.get(f"/api/cases/{self.case_id}/export/{kind}?"
                             f"lang=en&protection={protection}")
                self.assertEqual(r.status_code, 200, (kind, protection))


class Frontend(unittest.TestCase):
    js = (ROOT / "static" / "app.js").read_text(encoding="utf-8")
    html = (ROOT / "static" / "index.html").read_text(encoding="utf-8")
    css = (ROOT / "static" / "styles.css").read_text(encoding="utf-8")

    def labels(self, lang, key):
        m = re.search(r"^  %s: \{" % lang, self.js, re.M)
        start = m.start()
        end = self.js.index("\n  },", start) if lang == "el" else len(self.js)
        found = re.search(r'    %s: "([^"]*)"' % key, self.js[start:end])
        return found.group(1)

    def test_cleanup_labels_explain_the_greek_word_in_english(self):
        for key in ("demo_cleanup_confirm", "bulk_demo_phrase"):
            en = self.labels("en", key)
            self.assertIn("ΚΑΘΑΡΙΣΜΟΣ DEMO", en)  # the word to type
            self.assertIn("Greek", en)
            self.assertIn("DEMO CLEANUP", en)
            self.assertNotIn("Πληκτρολόγησε", en)
            self.assertIn("ΚΑΘΑΡΙΣΜΟΣ DEMO", self.labels("el", key))
        en = self.labels("en", "clear_confirm_label")
        self.assertIn("ΚΑΘΑΡΙΣΜΟΣ", en)
        self.assertIn("Greek", en)
        self.assertIn("CLEAR", en)

    def test_english_label_has_no_other_greek(self):
        for key in ("demo_cleanup_confirm", "bulk_demo_phrase",
                    "clear_confirm_label"):
            rest = self.labels("en", key).replace("ΚΑΘΑΡΙΣΜΟΣ", "")
            self.assertFalse(GREEK.search(rest), key)

    def test_server_confirmation_messages_are_explained_in_english(self):
        for text in ("Για καθαρισμό γράψε ΚΑΘΑΡΙΣΜΟΣ DEMO.",
                     "Για καθαρισμό γράψε ΚΑΘΑΡΙΣΜΟΣ στο πεδίο επιβεβαίωσης."):
            shown = i18n.translate_text(text, "en")
            self.assertIn("Greek", shown)
            self.assertIn("ΚΑΘΑΡΙΣΜΟΣ", shown)
            self.assertFalse(GREEK.search(shown.replace("ΚΑΘΑΡΙΣΜΟΣ", "")))
            self.assertEqual(i18n.translate_text(text, "el"), text)

    def test_confirmation_word_check_is_unchanged(self):
        from app import admin_users
        self.assertIn('"ΚΑΘΑΡΙΣΜΟΣ DEMO"', pathlib.Path(
            admin_users.__file__).read_text(encoding="utf-8"))

    def test_static_markup_has_no_greek_default_outside_i18n_hooks(self):
        self.assertIn('id="activecase" data-i18n="no_case_active">No case',
                      self.html)
        self.assertIn('alt="Reverse-photo image preview" '
                      'data-i18n-alt="rphoto_preview_alt"', self.html)
        self.assertNotIn("Χωρίς υπόθεση (οι έρευνες", self.html)

    def test_page_is_hidden_until_first_i18n_pass_with_failsafe(self):
        self.assertIn("html:not(.i18n-ready) body { visibility: hidden;", self.css)
        self.assertIn("animation: i18n-reveal 0s 3s forwards", self.css)
        self.assertIn('classList.add("i18n-ready")', self.js)
        first = self.js.index("\napplyStaticI18n();\n")
        self.assertLess(first, self.js.index('classList.add("i18n-ready")'))


if __name__ == "__main__":
    unittest.main()
