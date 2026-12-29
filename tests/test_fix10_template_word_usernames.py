"""FIX-10 regression tests: e-mail targets whose local part is a common word.

Root cause: the local part of an e-mail target (``demo`` in
``demo@example.com``) is registered as a known username.  The *rendered*
document was then validated with the username matched as a whole word over
the whole text, so it collided with the export's own fixed vocabulary
("DEMO"/"Status"/"Case" labels, JSON keys such as "id"/"type", redaction
categories such as "email:2", the CSS class "demo-banner") and every
partial/strict export of that investigation (and of any case containing it)
was blocked with HTTP 422 (username).  Pre-existing since the baseline.

Fix: every data string is still scrubbed and strictly validated field by field
(unchanged); the rendered prose is validated with every category except the
whole-word username match, which stays enforced on every link destination.
The redaction validator itself (app/redaction.py) is not touched."""
import io
import json
import os
import re
import tempfile
import unittest
import zipfile
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="osint-fix10-"))
os.environ.setdefault("AUTH_ENABLED", "true")
os.environ.setdefault("MONITORING_SCHEDULER", "false")

import httpx  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from pypdf import PdfReader  # noqa: E402
from reportlab.pdfgen import canvas  # noqa: E402

from app import auth, db, main, redaction, reports  # noqa: E402

# short and common words, words from the export vocabulary, a dotted local
# part and a distinctive one
LOCAL_PARTS = ("demo", "a", "id", "type", "no", "case", "status", "report",
               "email", "open", "user", "name", "lang", "protection",
               "john.doe", "xk7q9z")
DISTINCTIVE = "xk7q9z"
FORMATS = ("pdf", "html", "txt", "json")
LEVELS = ("partial", "strict")


async def _offline(self, request, *args, **kwargs):
    raise httpx.ConnectError("offline (test)", request=request)


def pdf_text(data):
    return "\n".join(p.extract_text() for p in PdfReader(io.BytesIO(data)).pages)


def text_of(response, fmt):
    return pdf_text(response.content) if fmt == "pdf" else response.text


class EmailLocalPartExports(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        env = mock.patch.dict(os.environ, {
            "DATA_DIR": tempfile.mkdtemp(prefix="osint-fix10-")})
        env.start()
        cls.addClassCleanup(env.stop)
        patcher = mock.patch.object(httpx.AsyncClient, "send", _offline)
        patcher.start()
        cls.addClassCleanup(patcher.stop)
        db.init_db()
        auth.create_user("f10admin", "f10admin-password-123", "admin")
        cls.client = TestClient(main.app)
        cls.client.__enter__()
        cls.addClassCleanup(cls.client.__exit__, None, None, None)
        assert cls.client.post("/api/auth/login", json={
            "username": "f10admin",
            "password": "f10admin-password-123"}).status_code == 200
        cls.case_id = cls.client.post(
            "/api/cases", json={"title": "fix10 case"}).json()["id"]
        # "id" is investigated outside the case: a profile link of another
        # target in the same case may contain the URL syntax "?id=" (see the
        # known limitation in the FIX-10 report)
        cls.ids = {lp: cls.investigate(
            f"{lp}@example.com", None if lp == "id" else cls.case_id)
            for lp in LOCAL_PARTS}
        cls.username_target = cls.investigate("demo", cls.case_id)

    @classmethod
    def investigate(cls, target, case_id):
        main._rate.clear()
        body = {"target": target, "force": True, "lang": "en"}
        if case_id is not None:
            body["case_id"] = case_id
        r = cls.client.post("/api/investigate", json=body)
        assert r.status_code == 200, (target, r.text)
        return r.json()["id"]

    def get(self, url):
        main._rate.clear()
        return self.client.get(url)

    def export(self, inv_id, fmt, protection, lang="en"):
        return self.get(f"/api/investigations/{inv_id}/export?format={fmt}"
                        f"&lang={lang}&protection={protection}")

    def case_report(self, fmt, protection, lang="en"):
        return self.get(f"/api/cases/{self.case_id}/report?format={fmt}"
                        f"&lang={lang}&protection={protection}")

    # ---- the reported failure: every format, single investigation
    def test_demo_example_com_exports_in_every_format_and_level(self):
        inv_id = self.ids["demo"]
        for protection in ("standard",) + LEVELS:
            for fmt in FORMATS:
                r = self.export(inv_id, fmt, protection)
                self.assertEqual(r.status_code, 200,
                                 (protection, fmt, r.text[:150]))

    def test_common_and_short_local_parts_export_in_every_format(self):
        for lp, inv_id in self.ids.items():
            for protection in LEVELS:
                for fmt in FORMATS:
                    r = self.export(inv_id, fmt, protection)
                    self.assertEqual(r.status_code, 200,
                                     (lp, protection, fmt, r.text[:150]))

    def test_greek_exports_too(self):
        for lp in ("demo", "status", "id"):
            for protection in LEVELS:
                for fmt in FORMATS:
                    r = self.export(self.ids[lp], fmt, protection, lang="el")
                    self.assertEqual(r.status_code, 200, (lp, protection, fmt))

    def test_username_target_named_like_a_template_word_exports(self):
        for protection in LEVELS:
            for fmt in FORMATS:
                r = self.export(self.username_target, fmt, protection)
                self.assertEqual(r.status_code, 200, (protection, fmt))

    # ---- the reported failure: case-level outputs
    def test_case_reports_export_in_every_format_and_level(self):
        for protection in ("standard",) + LEVELS:
            for fmt in FORMATS:
                r = self.case_report(fmt, protection)
                self.assertEqual(r.status_code, 200,
                                 (protection, fmt, r.text[:150]))

    def test_redacted_dossier_exports(self):
        for protection in ("standard",) + LEVELS:
            r = self.case_report("dossier", protection)
            self.assertEqual(r.status_code, 200, (protection, r.text[:150]))

    def test_redacted_case_zip_exports(self):
        expected = {"partial": "report.pdf", "strict": "dossier.html"}
        for protection, name in expected.items():
            r = self.get(f"/api/cases/{self.case_id}/export.zip"
                         f"?lang=en&protection={protection}")
            self.assertEqual(r.status_code, 200, (protection, r.text[:150]))
            names = zipfile.ZipFile(io.BytesIO(r.content)).namelist()
            self.assertIn(name, names)
            self.assertNotIn("report-pdf-error.txt", names)

    # ---- no identifier survives in protected output
    def test_no_address_or_distinctive_local_part_in_protected_output(self):
        inv_id = self.ids[DISTINCTIVE]
        for protection in LEVELS:
            for fmt in FORMATS:
                text = text_of(self.export(inv_id, fmt, protection), fmt)
                self.assertNotIn(f"{DISTINCTIVE}@", text, (protection, fmt))
                self.assertNotIn(DISTINCTIVE, text, (protection, fmt))
        for protection in LEVELS:
            for fmt in FORMATS:
                text = text_of(self.case_report(fmt, protection), fmt)
                self.assertNotIn(DISTINCTIVE, text, (protection, fmt))

    def test_no_full_address_and_no_local_part_in_data_values(self):
        """Common words: the data (targets, entities, titles, summaries) must
        still be masked; only the template's own words remain."""
        for lp in ("demo", "case", "status", "email"):
            for protection in LEVELS:
                for fmt in FORMATS:
                    text = text_of(self.export(self.ids[lp], fmt, protection),
                                   fmt)
                    self.assertNotIn(f"{lp}@example.com", text.lower(),
                                     (lp, protection, fmt))
                data = self.export(self.ids[lp], "json", protection).json()
                strings = []

                def walk(v):
                    if isinstance(v, dict):
                        for x in v.values():
                            walk(x)
                    elif isinstance(v, list):
                        for x in v:
                            walk(x)
                    elif isinstance(v, str):
                        strings.append(v)
                walk(data["investigations"])
                self.assertFalse([s for s in strings
                                  if f"{lp}@example.com" in s.lower()],
                                 (lp, protection))
                # the username entity derived from the local part is masked
                derived = [e["value"]
                           for inv in data["investigations"]
                           for e in inv["result"].get("entities", [])
                           if e.get("type") == "username"]
                self.assertTrue(derived, (lp, protection))
                for value in derived:
                    self.assertNotEqual(value.lower(), lp, (lp, protection))

    def test_standard_export_still_shows_the_full_address(self):
        r = self.export(self.ids["demo"], "json", "standard")
        self.assertIn("demo@example.com", r.text)

    def test_stored_investigation_unchanged_by_protected_exports(self):
        inv_id = self.ids["demo"]
        before = self.get(f"/api/investigations/{inv_id}").json()
        for protection in LEVELS:
            for fmt in FORMATS:
                self.export(inv_id, fmt, protection)
        after = self.get(f"/api/investigations/{inv_id}").json()
        self.assertEqual(before["result"], after["result"])
        self.assertEqual(before["sha256"], after["sha256"])


class ValidatorStaysStrict(unittest.TestCase):
    """The fix must not weaken any protection."""

    def redactor(self, mode="partial", users=("demo",)):
        return redaction.Redactor(mode, known_usernames=users)

    def test_redaction_module_validator_is_unchanged(self):
        r = self.redactor()
        self.assertIn("username", r.find_residuals("DEMO"))
        self.assertIn("username", r.find_residuals({"note": "met demo today"}))
        with self.assertRaises(redaction.RedactionValidationError):
            r.validate({"note": "met demo today"})
        with self.assertRaises(redaction.RedactionValidationError):
            self.redactor(users=()).validate({"note": "call +30 6971234567"})

    def test_field_level_username_leak_is_still_blocked(self):
        for mode in LEVELS:
            red = redaction.Redactor(mode)
            red.known_usernames.add("jdoe77x")
            with self.assertRaises(redaction.RedactionValidationError):
                red.validate({"summary": "profile jdoe77x found"})
            masked = red.redact_structure({"summary": "profile jdoe77x found"})
            self.assertNotIn("jdoe77x", json.dumps(masked))
            red.validate(masked)

    def test_template_word_allowed_in_prose_but_not_in_a_link(self):
        for mode in LEVELS:
            red = self.redactor(mode)
            reports._check_text("DEMO: No\nStatus open\nCase report", red)
            with self.assertRaises(redaction.RedactionValidationError):
                reports._check_text("see https://demo.tumblr.com/post", red)
            with self.assertRaises(redaction.RedactionValidationError):
                reports._check_text("see https://x.example/a?u=%64emo", red)

    def test_other_categories_still_enforced_in_prose(self):
        red = self.redactor(users=("demo",))
        for leak in ("call +30 6971234567", "mail jane.roe@example.org",
                     "iban GR1601101250000000012300695",
                     "ip 203.0.113.77"):
            with self.assertRaises(redaction.RedactionValidationError, msg=leak):
                reports._check_text(f"DEMO {leak}", red)

    def test_investigator_names_still_enforced_in_prose(self):
        red = redaction.Redactor("partial", known_names={"Maria Papadopoulou"})
        with self.assertRaises(redaction.RedactionValidationError):
            reports._check_text("prepared by Maria Papadopoulou", red)

    def test_rendered_html_username_in_href_is_blocked(self):
        red = self.redactor()
        ok = '<p class="demo-banner">DEMO</p><a href="https://example.org/">x</a>'
        self.assertEqual(reports._validate_rendered(ok, red), ok)
        bad = '<p>ok</p><a href="https://demo.tumblr.com/">x</a>'
        with self.assertRaises(redaction.RedactionValidationError):
            reports._validate_rendered(bad, red)

    def test_rendered_pdf_username_in_link_destination_is_blocked(self):
        def pdf(uri):
            buf = io.BytesIO()
            c = canvas.Canvas(buf)
            c.drawString(72, 700, "DEMO No Status open")
            c.linkURL(uri, (72, 690, 200, 710))
            c.save()
            return buf.getvalue()
        red = self.redactor()
        good = pdf("https://example.org/a")
        self.assertEqual(reports._validate_rendered(good, red), good)
        with self.assertRaises(redaction.RedactionValidationError):
            reports._validate_rendered(pdf("https://demo.tumblr.com/"), red)

    def test_username_in_user_controlled_reference_blocks_the_export(self):
        case = {"id": 1, "title": "t", "created_by": "demo",
                "created_at": "2026-12-26T16:20:26Z", "status": "open",
                "reference": "demo"}
        for mode in LEVELS:
            with self.assertRaises(redaction.RedactionValidationError):
                reports.report_txt(case, [], [], [], [], protection=mode)
        case["reference"] = "INV-1"
        for mode in LEVELS:
            red = redaction.Redactor(mode, known_usernames=("demo",))
            reports._check_user_controlled_fields(case, red)

    def test_pdf_title_case_part_is_checked_but_template_prefix_is_not(self):
        def pdf(title):
            buf = io.BytesIO()
            c = canvas.Canvas(buf)
            c.setTitle(title)
            c.drawString(72, 700, "safe")
            c.save()
            return buf.getvalue()
        red = redaction.Redactor("strict", known_usernames=("case",))
        ok = pdf("Case report \u2014 \u0388\u03c1\u03b5\u03c5\u03bd\u03b1 #5")
        self.assertEqual(reports._validate_rendered(ok, red), ok)
        with self.assertRaises(redaction.RedactionValidationError):
            reports._validate_rendered(
                pdf("Case report \u2014 about case"), red)

    def test_standard_mode_never_validates(self):
        red = redaction.Redactor("standard", known_usernames=("demo",))
        text = "see https://demo.tumblr.com/"
        self.assertEqual(reports._validate_rendered(text, red), text)


if __name__ == "__main__":
    unittest.main()
