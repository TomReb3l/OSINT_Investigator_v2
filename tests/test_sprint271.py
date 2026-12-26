"""v2.31.15 header: account always visible, Guide before Settings."""
import os, tempfile, unittest
from pathlib import Path
os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="osint-test271-"))
os.environ.setdefault("AUTH_ENABLED", "true")
os.environ["MONITORING_SCHEDULER"] = "false"
from app import guide
from app.paths import VERSION
ROOT = Path(__file__).resolve().parent.parent
HTML = (ROOT / "static/index.html").read_text(encoding="utf-8")
CSS = (ROOT / "static/styles.css").read_text(encoding="utf-8")
JS = (ROOT / "static/app.js").read_text(encoding="utf-8")

class Header271Tests(unittest.TestCase):
    def test_version_guide_docs(self):
        self.assertEqual(VERSION, "2.31.22")
        self.assertIn("v2.31.22", str(guide.guide_view("el")))
        self.assertIn("v2.31.22", str(guide.guide_view("en")))
        self.assertIn("Version 2.31.22", (ROOT / "README.md").read_text(encoding="utf-8"))
        self.assertIn("## 2.31.22", (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"))
        self.assertIn("/static/styles.css?v=2.31.22", HTML)
        self.assertIn("/static/app.js?v=2.31.22", HTML)

    def test_account_outside_more(self):
        header = HTML.split("</header>")[0]
        self.assertLess(header.index('id="userbox"'), header.index('id="headermenu"'))
        self.assertLess(header.index('id="userbox"'), header.index('id="headermore"'))
        self.assertEqual(header.count('id="userbox"'), 1)
        self.assertIn("v2.27.1 header account always visible", CSS)
        self.assertIn("#accountactions{display:contents}", CSS)
        self.assertIn('$("accountactions").innerHTML', JS)

    def test_more_order_guide_before_settings_rest_same(self):
        more = HTML.split('id="headermore"', 1)[1].split("</header>")[0]
        order = [more.index(f'id="{i}"') for i in (
            "langselect", "connectivity", "recheck", "palettebtn",
            "guidebtn", "settingsbtn", "accountactions")]
        self.assertEqual(order, sorted(order))

if __name__ == "__main__":
    unittest.main()
