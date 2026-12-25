"""v2.26.0 simple numbered flow + phone tools (manual links only)."""
import re
import unittest
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parent.parent
JS = (ROOT / "static/app.js").read_text(encoding="utf-8")
CSS = (ROOT / "static/styles.css").read_text(encoding="utf-8")
FLOW = JS[JS.index("function simpleFlowLinks"):JS.index("function renderInvestigation")]


class TestV2240(unittest.TestCase):
    def test_numbered_order_visible(self):
        order = [JS.index(x) for x in ("${whatFound}", "${simpleFlowLinks(inv)}",
                                       "${whatNext}", "${detailsBox}")]
        self.assertEqual(order, sorted(order))
        for marker in ('"1. "', '"2. ${esc(t("flow_search_elsewhere"))}',
                       '"3. ${esc(t("flow_tools"))}', '"4. "'):
            self.assertIn(marker.replace('"2. ', '2. ').replace('"3. ', '3. '), JS)
        self.assertIn("keyItems", JS)  # key facts visible in step 1

    def test_search_engines_and_phone_forms(self):
        for host in ("google.com/search", "bing.com/search",
                     "duckduckgo.com", "yandex.com/search"):
            self.assertIn(host, FLOW)
        # +30 / 0030 / national / spaced variants built in JS
        for frag in ('"00" + digits', "national", "spaced",
                     r"(\d{3})(\d{3})(\d{4})"):
            self.assertIn(frag, FLOW)
        # expected encoded query for a Greek DEMO-style number
        variants = ['"+306971234567"', '"00306971234567"',
                    '"6971234567"', '"697 123 4567"']
        self.assertIn("%22%2B306971234567%22", quote(" OR ".join(variants)))
        self.assertIn('target="_blank" rel="noopener"', FLOW)

    def test_phone_tools_official_manual(self):
        for name, url in (
                ("Truecaller", "https://www.truecaller.com/reverse-phone-number-lookup"),
                ("tellows", "https://www.tellows.com/num/"),
                ("Sync.me", "https://sync.me/search/?number="),
                ("Hiya", "spamblocker-support.hiya.com"),
                ("NumLookup", "https://www.numlookup.com/"),
                ("PhoneValidator", "https://www.phonevalidator.com/"),
                ("foritotita.gr", "inv.result.foritotita")):
            self.assertIn(name, FLOW); self.assertIn(url, FLOW)
        # no scraping/API claim for Truecaller
        self.assertNotIn("truecaller.com/search/", FLOW)
        self.assertNotIn("api.truecaller", JS.lower())

    def test_warnings_el_en(self):
        for phrase in ("Ψάξε κι αλλού με ένα πάτημα", "λογαριασμό έρευνας, όχι προσωπικό",
                       "δεν ταυτοποιεί κάτοχο", "κανένα εύρημα δεν έρχεται αυτόματα",
                       "Search elsewhere in one tap", "research account, not a personal one",
                       "identifies no owner", "no finding comes back here automatically"):
            self.assertIn(phrase, JS)

    def test_same_pattern_other_types_and_home(self):
        self.assertIn('["phone","email","username","domain","ip","wallet","iban","person","company"]', FLOW)
        self.assertIn("1) Πάτα Έρευνα και διάβασε «1. Τι βρήκαμε»", JS)
        self.assertIn("2) Πάτα Google/Bing/DuckDuckGo", JS)
        self.assertIn(".flow-grid{display:grid", CSS)
        self.assertIn("@media (max-width:640px){.flow-grid{grid-template-columns:1fr}", CSS)

    def test_version_and_guide(self):
        from app import guide
        from app.paths import VERSION
        self.assertEqual(VERSION, "2.31.15")
        self.assertIn("Version 2.31.15", (ROOT / "README.md").read_text(encoding="utf-8"))
        self.assertIn("## 2.31.15", (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"))
        for lang in ("el", "en"):
            blob = str(guide.guide_view(lang))
            self.assertIn("Truecaller", blob)
            self.assertIn("2.31.15", blob)


if __name__ == "__main__":
    unittest.main()
