"""FIX-08 regression tests: no duplicated report sections.

Every investigation stores its scan summary twice: as ``result["scan"]``
and as a visible «Scan profile & modules» section. The exports used to
print the section and then print the scan lines again. The facts must now
appear once per investigation in PDF, HTML and TXT, while legacy results
that only have ``scan`` still show them, and stored evidence is unchanged."""
import copy
import html
import io
import os
import re
import tempfile
import unittest
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="osint-fix08-"))
os.environ.setdefault("AUTH_ENABLED", "true")
os.environ.setdefault("MONITORING_SCHEDULER", "false")

import httpx  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from pypdf import PdfReader  # noqa: E402

from app import auth, db, main, reports  # noqa: E402

LABELS = {"en": ("Scan profile & modules", "Scan profile", "Modules used",
                 "Modules skipped"),
          "el": ("Προφίλ σάρωσης & modules", "Προφίλ σάρωσης",
                 "Modules που χρησιμοποιήθηκαν", "Modules που παραλείφθηκαν")}
TARGETS = ("example.com", "8.8.8.8", "fix08_user")


async def _offline(self, request, *args, **kwargs):
    raise httpx.ConnectError("offline (test)", request=request)


def pdf_text(data: bytes) -> str:
    return "\n".join(p.extract_text()
                     for p in PdfReader(io.BytesIO(data)).pages)


def flat(text: str) -> str:
    return re.sub(r"\s+", " ", html.unescape(text))


class NoDuplicateSections(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        env = mock.patch.dict(os.environ, {
            "DATA_DIR": tempfile.mkdtemp(prefix="osint-fix08-")})
        env.start()
        cls.addClassCleanup(env.stop)
        patcher = mock.patch.object(httpx.AsyncClient, "send", _offline)
        patcher.start()
        cls.addClassCleanup(patcher.stop)
        main._rate.clear()
        db.init_db()
        auth.create_user("f8admin", "f8admin-password-123", "admin")
        cls.client = TestClient(main.app)
        cls.client.__enter__()
        cls.addClassCleanup(cls.client.__exit__, None, None, None)
        assert cls.client.post("/api/auth/login", json={
            "username": "f8admin", "password": "f8admin-password-123"}
        ).status_code == 200
        cls.case_id = cls.client.post(
            "/api/cases", json={"title": "fix08 case"}).json()["id"]
        cls.ids = {}
        for target in TARGETS:
            r = cls.client.post("/api/investigate", json={
                "target": target, "case_id": cls.case_id})
            assert r.status_code == 200, (target, r.text)
            cls.ids[target] = r.json()["id"]

    def fetch(self, url):
        r = self.client.get(url)
        self.assertEqual(r.status_code, 200, (url, r.text[:200]))
        return r

    def assert_once(self, text, lang, expected=1, where=""):
        text = flat(text)
        title, profile, used, skipped = LABELS[lang]
        self.assertEqual(text.count(title), expected, (where, "title"))
        for label in (used, skipped):
            self.assertEqual(text.count(label), expected, (where, label))

    # --- single investigation, every format, both languages
    def test_single_investigation_exports_show_scan_summary_once(self):
        for lang in ("en", "el"):
            for target, inv_id in self.ids.items():
                base = f"/api/investigations/{inv_id}/export?lang={lang}"
                where = (target, lang)
                self.assert_once(
                    pdf_text(self.fetch(base + "&format=pdf").content),
                    lang, where=where + ("pdf",))
                self.assert_once(self.fetch(base + "&format=html").text,
                                 lang, where=where + ("html",))
                self.assert_once(self.fetch(base + "&format=txt").text,
                                 lang, where=where + ("txt",))

    def test_profile_row_is_not_repeated_in_pdf(self):
        for lang in ("en", "el"):
            title, profile, used, _ = LABELS[lang]
            text = flat(pdf_text(self.fetch(
                f"/api/investigations/{self.ids['example.com']}/export"
                f"?format=pdf&lang={lang}").content))
            # "<profile label> <profile name> (<key>)" appears in one row
            rows = re.findall(re.escape(profile) + r" \S+ \((?:full|fast|passive)\)",
                              text)
            self.assertEqual(len(rows), 1, (lang, rows))

    # --- whole case: one summary per investigation
    def test_case_report_has_one_summary_per_investigation(self):
        for lang in ("en", "el"):
            n = len(self.ids)
            base = f"/api/cases/{self.case_id}/report?lang={lang}"
            self.assert_once(pdf_text(self.fetch(base + "&format=pdf").content),
                             lang, expected=n, where=(lang, "case pdf"))
            self.assert_once(self.fetch(base + "&format=html").text, lang,
                             expected=n, where=(lang, "case html"))
            self.assert_once(self.fetch(base + "&format=txt").text, lang,
                             expected=n, where=(lang, "case txt"))

    def test_protected_pdf_exports_keep_single_summary(self):
        inv = self.ids["example.com"]
        for protection in ("partial", "strict"):
            r = self.client.get(
                f"/api/investigations/{inv}/export?format=pdf&lang=en"
                f"&protection={protection}")
            self.assertEqual(r.status_code, 200, (protection, r.text[:200]))
            self.assert_once(pdf_text(r.content), "en",
                             where=("protected", protection))

    # --- generic guard: no section title is rendered twice per investigation
    def test_no_result_section_heading_repeats_in_pdf(self):
        for target, inv_id in self.ids.items():
            stored = self.fetch(f"/api/investigations/{inv_id}?lang=en").json()
            titles = [s["title"] for s in stored["result"]["sections"]]
            self.assertEqual(len(titles), len(set(titles)), target)
            lines = [l.strip() for l in pdf_text(self.fetch(
                f"/api/investigations/{inv_id}/export?format=pdf&lang=en"
            ).content).splitlines()]
            for title in titles:
                if len(title) < 40:
                    self.assertLessEqual(lines.count(title), 1, (target, title))

    # --- backward compatibility for results without the section
    def legacy(self, inv_id):
        inv = copy.deepcopy(self.fetch(f"/api/investigations/{inv_id}").json())
        res = inv["result"]
        self.assertTrue(res.get("scan"))
        res["sections"] = [s for s in res["sections"]
                           if s["title"] != "Προφίλ σάρωσης & modules"]
        return inv

    def test_legacy_result_without_section_still_shows_scan_lines_once(self):
        inv = self.legacy(self.ids["example.com"])
        case = {"id": 1, "title": "legacy", "reference": "", "status": "ανοιχτή",
                "created_at": inv["created_at"], "created_by": "x",
                "legal_basis": "", "description": ""}
        for lang in ("en", "el"):
            title, profile, used, skipped = LABELS[lang]
            txt = flat(reports.report_txt(case, [inv], [], [], [], lang=lang))
            html = flat(reports.report_html(case, [inv], [], [], [], lang=lang))
            pdf = flat(pdf_text(reports.report_pdf(case, [inv], [], [], [],
                                                   lang=lang)))
            for name, text in (("txt", txt), ("html", html), ("pdf", pdf)):
                self.assertEqual(text.count(used), 1, (lang, name))
                self.assertEqual(text.count(skipped), 1, (lang, name))
                self.assertEqual(text.count(title), 0, (lang, name))

    # --- evidence integrity
    def test_stored_evidence_and_json_export_are_unchanged(self):
        for target, inv_id in self.ids.items():
            stored = self.fetch(f"/api/investigations/{inv_id}").json()
            result = stored["result"]
            self.assertIn("Προφίλ σάρωσης & modules",
                          [s["title"] for s in result["sections"]])
            self.assertTrue(result["scan"]["modules_used"])
            self.assertEqual(db.canonical_hash(result), stored["sha256"], target)
            export = self.fetch(f"/api/investigations/{inv_id}/export"
                                f"?format=json&lang=en").text
            self.assertIn('"modules_used"', export)
            self.assertIn(stored["sha256"], export)

    def test_helper_recognises_both_titles_and_fallback(self):
        self.assertTrue(reports._has_scan_section(
            {"sections": [{"title": "Προφίλ σάρωσης & modules"}]}))
        self.assertTrue(reports._has_scan_section(
            {"sections": [{"title": "Scan profile & modules"}]}))
        self.assertFalse(reports._has_scan_section({"sections": [{"title": "x"}]}))
        self.assertFalse(reports._has_scan_section({}))
        self.assertEqual(reports._scan_lines({"result": {}}), [])


if __name__ == "__main__":
    unittest.main()
