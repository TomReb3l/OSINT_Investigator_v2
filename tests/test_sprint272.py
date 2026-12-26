"""v2.27.2 full-width responsive: no narrow centred cap anywhere."""
import unittest
from pathlib import Path

from app import guide
from app.paths import VERSION

ROOT = Path(__file__).resolve().parent.parent
CSS = (ROOT / "static/styles.css").read_text(encoding="utf-8")
HTML = (ROOT / "static/index.html").read_text(encoding="utf-8")


class FullWidthTest(unittest.TestCase):
    def test_version_and_docs(self):
        self.assertEqual(VERSION, "2.31.19")
        self.assertIn("v2.31.19", str(guide.guide_view("el")))
        self.assertIn("v2.31.19", str(guide.guide_view("en")))
        self.assertIn("Version 2.31.19", (ROOT / "README.md").read_text(encoding="utf-8"))
        self.assertIn("## 2.31.19", (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"))
        self.assertIn("/static/styles.css?v=2.31.19", HTML)
        self.assertIn("/static/app.js?v=2.31.19", HTML)

    def test_no_narrow_caps(self):
        block = CSS.split("v2.27.2 full-width responsive", 1)[1]
        self.assertIn("--page-max:none", block)
        self.assertIn("--tidy-max:none", block)
        self.assertIn("safe-area-inset-left", block)
        for sel in ("header,main", ".card.hero,#section-social",
                    ".overlay-card,.guide-card", ".bottomnav"):
            self.assertIn(sel, block)
        self.assertIn("max-width:none", block)
        # fluid margin only, never a fixed centred column
        self.assertIn("--page-pad:clamp(.65rem,1.2vw,1.5rem)", block)


if __name__ == "__main__":
    unittest.main()
