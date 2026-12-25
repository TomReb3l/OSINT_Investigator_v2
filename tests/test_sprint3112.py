"""v2.31.15 remaining DEMO defects."""
import asyncio
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="osint-test3112-"))
os.environ["MONITORING_SCHEDULER"] = "false"

from app import guide, keyed_sources, lookups  # noqa: E402
from app.paths import VERSION  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
JS = (ROOT / "static" / "app.js").read_text(encoding="utf-8")
HTML = (ROOT / "static" / "index.html").read_text(encoding="utf-8")
CSS = (ROOT / "static" / "styles.css").read_text(encoding="utf-8")


class RemainingDemo3112(unittest.TestCase):
    def test_version_and_guide(self):
        self.assertEqual(VERSION, "2.31.15")
        for lang in ("el", "en"):
            self.assertIn("v2.31.15", str(guide.guide_view(lang)))

    def test_image_button_reenabled_after_sample(self):
        # Re-enabled right after render, before follow-up reloads, and
        # in finally; selecting/cropping also enables it.
        self.assertIn('bindInvestigationActions($("imageresult"));\n'
                      '    // Re-enable immediately', JS)
        self.assertGreaterEqual(
            JS.count('$("runimage").removeAttribute("disabled")'), 2)
        self.assertIn('runBtn.disabled = false; '
                      'runBtn.removeAttribute("disabled")', JS)

    def test_redacted_checkbox_exactly_18px(self):
        self.assertIn('label.export-redacted>input[type="checkbox"]'
                      '{width:18px!important;height:18px!important;'
                      'min-width:18px!important;max-width:18px!important;'
                      'min-height:18px!important;flex:0 0 18px!important',
                      CSS)
        self.assertNotIn('label.export-redacted>input[type="checkbox"]'
                         '{width:22px', CSS)

    def test_modules_loading(self):
        self.assertIn("modules_loading", JS)
        self.assertIn('class="cap-loading modules-loading"', JS)
        self.assertIn('moduleList.setAttribute("aria-busy", "true")', JS)
        self.assertIn('moduleList.removeAttribute("aria-busy")', JS)

    def test_synthetic_placeholders(self):
        for bad in ("torvalds", "ΙΥΑ-1234", "Πόλη αστυνομία",
                    "City police"):
            self.assertNotIn(bad, JS)
            self.assertNotIn(bad, HTML)
        for good in ("demo.user.example", "ΑΒΓ-1234", "Πόλη | επάγγελμα",
                     "City | profession", "+1 202-555-0123"):
            self.assertIn(good, JS + HTML)

    def test_phone_country_usa_synthetic(self):
        with patch.object(lookups.modules, "allowed", return_value=True), \
                patch.object(keyed_sources, "abstractapi_phone_items",
                             return_value=[]), \
                patch.object(keyed_sources, "ipqs_phone_items",
                             return_value=[]):
            # _run_free_optional may still consult settings; stub it out.
            with patch.object(lookups, "_run_free_optional",
                              return_value=[]):
                result = asyncio.run(
                    lookups.lookup_phone("+1 202-555-0123"))
        text = str(result)
        self.assertIn("ΗΠΑ (USA)", text)
        self.assertIn("(US, +1)", text)
        self.assertIn("Συνθετικός αριθμός DEMO (ΗΠΑ)", text)
        self.assertIn("555-01xx", text)
        self.assertNotIn("Χώρα / περιοχή', 'value': '—", text)

    def test_abstract_synthetic_new_number(self):
        items = keyed_sources.parse_abstractapi_phone(
            {"phone_validation": {"is_valid": False}},
            "intelligence", "+12025550123")
        self.assertTrue(any("συνθετικός αριθμός DEMO" in i["label"]
                            for i in items))

    def test_ipqs_credits_admin_issue(self):
        items = keyed_sources.parse_ipqs_phone(
            {"success": False, "message": "Insufficient credits."})
        self.assertEqual(items[0]["status"], "unknown")
        self.assertIn("Θέμα admin", items[0]["value"])
        self.assertIn("δεν είναι «δεν βρέθηκε»", items[0]["value"])


if __name__ == "__main__":
    unittest.main()
