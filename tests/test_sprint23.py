"""v2.26.0: no floating result bar, centred nav, Social Media section."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CSS = (ROOT / "static/styles.css").read_text(encoding="utf-8")
JS = (ROOT / "static/app.js").read_text(encoding="utf-8")
HTML = (ROOT / "static/index.html").read_text(encoding="utf-8")
TAIL = CSS[CSS.index("/* v2.23.0"):]


class TestV2230(unittest.TestCase):
    def test_result_actions_not_floating(self):
        self.assertIn('class="result-actions"', JS)
        self.assertNotIn("sticky-actions", JS)
        self.assertNotIn("sticky-actions", CSS)
        self.assertIn(".result-actions{position:static", TAIL)
        # actions rendered after findings/steps/details in flow
        order = [JS.index(x) for x in ("${whatFound}", "${whatNext}",
                                       "${detailsBox}", "${resultActions}")]
        self.assertEqual(order, sorted(order))

    def test_mainnav_centred_symmetric(self):
        self.assertIn("justify-content:center", TAIL)
        self.assertIn("margin-inline:auto", TAIL)
        self.assertIn(".bottomnav{display:flex;justify-content:center", TAIL)
        self.assertIn(".bottomnav button{flex:1 1 0", TAIL)
        self.assertEqual(HTML.count('data-view-btn="social"'), 2)

    def test_social_section_46_platforms(self):
        self.assertIn('id="section-social"', HTML)
        self.assertIn('"social"', JS[JS.index("const APP_VIEWS"):JS.index("const APP_VIEWS")+120])
        block = JS[JS.index("const SOCIAL_PLATFORMS"):JS.index("};", JS.index("const SOCIAL_PLATFORMS"))]
        names = re.findall(r'"([^"]+)"', block.split(":",1)[1])
        # keys are unquoted; quoted strings are platform names
        self.assertEqual(len(set(names)), 46, names)
        for cat in ("confirmed", "manual"):
            self.assertIn(f"social_cat_{cat}", JS)
        self.assertIn('main[data-view="social"] .content>:not(#section-social){display:none}', TAIL)

    def test_social_account_warnings_el_en(self):
        for phrase in ("ξεχωριστός λογαριασμός έρευνας", "όχι τον προσωπικό",
                       "δεν αποθηκεύει social credentials",
                       "Μην παραβιάζεις τους όρους",
                       "ψεύτικη ταυτότητα", "χωρίς νόμιμη βάση",
                       "separate research account", "not your personal",
                       "stores no social credentials",
                       "Do not violate any platform",
                       "false identity", "legal basis"):
            self.assertIn(phrase, JS)
        # no social credential input anywhere in the section
        section = HTML[HTML.index('id="section-social"'):HTML.index('id="section-capture"')]
        self.assertNotIn('type="password"', section)

    def test_version(self):
        from app.paths import VERSION
        self.assertEqual(VERSION, "2.31.23")
        self.assertIn("Version 2.31.23", (ROOT/"README.md").read_text(encoding="utf-8"))
        self.assertIn("## 2.31.23", (ROOT/"CHANGELOG.md").read_text(encoding="utf-8"))
        self.assertIn("/static/styles.css?v=2.31.23", HTML)
        self.assertIn("/static/app.js?v=2.31.23", HTML)


if __name__ == "__main__":
    unittest.main()
