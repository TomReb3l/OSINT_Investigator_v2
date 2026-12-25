"""v2.31.10 live DEMO findings fixes."""
import asyncio
import unittest
from pathlib import Path
from unittest.mock import patch

from app import entities, guide, lookups, plate
from app.paths import VERSION

ROOT = Path(__file__).resolve().parent.parent
JS = (ROOT / "static" / "app.js").read_text(encoding="utf-8")
HTML = (ROOT / "static" / "index.html").read_text(encoding="utf-8")


class LiveDemoFixesTests(unittest.TestCase):
    def test_social_categories_exact_28_plus_18(self):
        names = [p[0] for p in lookups.PLATFORMS]
        self.assertEqual(len(names), 28)
        self.assertEqual(len(lookups.MANUAL_PROFILE_LINKS), 18)
        for name in ("Hacker News", "Keybase", "Mastodon (mastodon.social)", "Tumblr",
                     "WordPress.com", "Patreon"):
            self.assertIn(name, names)
        self.assertIn("28 αυτόματοι έλεγχοι", HTML)
        self.assertIn("slice(0, inv.type === \"username\" ? 40 : 18)", JS)

    def test_domain_card_ip_and_plate_without_hyphen(self):
        self.assertEqual(plate.normalize_plate("ΑΒΓ1234")["plate"], "ABG1234")
        self.assertTrue(plate.is_plate_target("ΑΒΓ1234"))
        self.assertEqual(lookups.detect_type("ΑΒΓ1234"), "plate")
        src = (ROOT / "app" / "lookups.py").read_text(encoding="utf-8")
        self.assertIn('if resolved == "domain":', src)
        self.assertIn('resolved = "ip"', src)

    def test_darkweb_email_not_onion(self):
        src = (ROOT / "app" / "lookups.py").read_text(encoding="utf-8")
        self.assertIn("not darkweb.is_onion_target(target)", src)
        self.assertIn('resultBoxId = "darkweb_result"', JS)
        self.assertIn('id="darkweb_result"', HTML)

    def test_email_null_mx_and_phone_caveats(self):
        src = (ROOT / "app" / "lookups.py").read_text(encoding="utf-8")
        self.assertIn("RFC 7505 null MX", src)
        self.assertIn("Πιθανός πλασματικός/μη εκχωρημένος αριθμός", src)
        self.assertIn("σφάλμα/παλιά καταχώριση τρίτης πηγής", src)

    def test_source_status_unknown_and_pivots_documented(self):
        result = {"sources": ["Hudson Rock"], "caveats": [], "sections": [
            {"title": "Dark Web", "items": [
                {"label": "Hudson Rock", "value": "Άγνωστο — δεν απάντησε"}]}]}
        self.assertEqual(lookups._source_status(result)[0]["status"], "failed")
        noisy = {"summary": "", "entities": [], "sections": [
            {"title": "OTX", "items": [{"label": "OTX pulse",
             "value": "nintendo.com 228.8.8.8"}], "links": [
             {"url": "https://apple.com/x"}]}]}
        text = entities.investigation_text(noisy)
        self.assertNotIn("nintendo.com", text)
        self.assertNotIn("apple.com", text)

    def test_frontend_clear_stale_social_duplicate_guide_demo(self):
        for token in ("clearNewInvestigation", "clearRunMessages", "cardInputs",
                      'resultBoxId = "social_result"',
                      "χωρίς υπόθεση ή στην ίδια υπόθεση",
                      "norm(hay).includes(norm(q))",
                      "osint-demo.txt", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"):
            self.assertIn(token, JS)
        self.assertIn("EL000000000", HTML)
        self.assertIn('id="social_result"', HTML)

    def test_version_whats_new(self):
        self.assertEqual(VERSION, "2.31.10")
        for lang in ("el", "en"):
            text = str(guide.guide_view(lang))
            self.assertIn("v2.31.10", text)
            self.assertIn("Hacker News", text)


if __name__ == "__main__":
    unittest.main()
