"""Findings an investigator records by hand from a search or a link."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("AUTH_ENABLED", "false")

from fastapi.testclient import TestClient  # noqa: E402

from app import db, main  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
FINDING = {"source": "Google", "finding_url": "https://example.org/jane.roe",
           "finding_result": "possible", "note": "synthetic listing"}


class RecordedFindings(unittest.TestCase):
    def setUp(self):
        no_auth = mock.patch.dict(os.environ, {"AUTH_ENABLED": "false"})
        no_limit = mock.patch.object(main, "rate_check")
        no_auth.start(), no_limit.start()
        self.addCleanup(mock.patch.stopall)
        self.client = TestClient(main.app)
        self.client.__enter__()
        self.addCleanup(self.client.__exit__, None, None, None)
        case = self.client.post("/api/cases", json={"title": "finds"}).json()
        self.case = case["id"]
        self.inv = main.store_investigation(
            {"type": "username", "target": "jane.roe", "summary": "s",
             "sections": [], "caveats": [], "sources": [], "entities": []},
            self.case, "x", "admin")["id"]
        self.url = f"/api/investigations/{self.inv}/manual-checks"

    def record(self, **over):
        return self.client.post(self.url, json={**FINDING, **over})

    def test_it_is_kept_and_audited(self):
        check = self.record().json()["manual_checks"][-1]
        self.assertEqual((check["kind"], check["finding_result"]),
                         ("finding", "possible"))
        audit = self.client.get("/api/audit").text
        self.assertIn("manual_check_recorded", audit)

    def test_only_web_links_and_known_results_are_accepted(self):
        self.assertEqual(
            self.record(finding_url="javascript:alert(1)").status_code, 400)
        self.assertEqual(
            self.record(finding_result="certain").status_code, 422)

    def test_it_does_not_tick_off_an_official_lookup(self):
        inv = self.record().json()
        self.assertEqual(db.official_checks(inv), [])

    def test_every_report_format_shows_it(self):
        self.record()
        for fmt in ("txt", "html", "json"):
            body = self.client.get(
                f"/api/investigations/{self.inv}/export?format={fmt}&lang=en")
            self.assertEqual(body.status_code, 200, body.text[:200])
            self.assertIn("synthetic listing", body.text, fmt)

    def test_protected_exports_mask_the_target_in_the_link(self):
        self.record()
        for fmt in ("txt", "html", "json", "pdf"):
            body = self.client.get(
                f"/api/investigations/{self.inv}/export?format={fmt}"
                "&protection=strict")
            self.assertEqual(body.status_code, 200, body.text[:200])
            self.assertNotIn(b"jane.roe", body.content, fmt)
            from test_fix19_strict_targets import texts
            for _, text in texts("report." + fmt, body.content):
                self.assertNotIn("example.org", text)

    def test_finding_domain_policy_in_zip(self):
        from test_fix19_strict_targets import texts
        self.record()
        for mode in ("strict", "partial"):
            body = self.client.get(f"/api/cases/{self.case}/export.zip?protection={mode}")
            self.assertEqual(body.status_code, 200)
            files = dict(texts("case.zip", body.content))
            if mode == "strict":
                self.assertEqual(set(files), {"dossier.html", "manifest.json"})
                self.assertNotIn("example.org", str(files))
            else:
                self.assertIn("example.org", files["report.json"])


class RecordFormInTheUi(unittest.TestCase):
    def test_the_form_is_wired_and_translated(self):
        js = (ROOT / "static" / "app.js").read_text(encoding="utf-8")
        self.assertIn("findingFormHtml(inv.id", js)
        self.assertIn('querySelectorAll("[data-fnsave]")', js)
        self.assertEqual(js.count("    finding_add: "), 2)


if __name__ == "__main__":
    unittest.main()
