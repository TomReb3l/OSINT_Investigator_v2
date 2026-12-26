"""v2.31.15 neutral badge tests."""
import unittest
from pathlib import Path

from PIL import Image

from app import guide, reports
from app.paths import VERSION

ROOT = Path(__file__).resolve().parent.parent
HTML = (ROOT / "static" / "index.html").read_text(encoding="utf-8")
CSS = (ROOT / "static" / "styles.css").read_text(encoding="utf-8")


class NeutralBadgeTests(unittest.TestCase):
    def test_original_preserved(self):
        p = ROOT / "assets" / "osint-badge-original.png"
        if not p.exists():
            self.skipTest("binary emblem original omitted from text-only repo; "
                          "manual binary package provides it")
        with Image.open(p) as im:
            self.assertEqual(im.size, (1254, 1254))

    def test_web_derivatives_sizes_and_transparency(self):
        expected = {
            "logo-osint-512.png": 512, "logo-osint-256.png": 256,
            "logo-osint-128.png": 128, "logo-osint-64.png": 64,
            "favicon-32.png": 32, "favicon-16.png": 16,
            "icon-192.png": 192, "icon-512.png": 512,
            "icon-maskable-512.png": 512, "apple-touch-icon.png": 180,
        }
        for name, size in expected.items():
            p = ROOT / "static" / name
            self.assertTrue(p.exists(), name)
            self.assertLess(p.stat().st_size, 150_000, name)
            with Image.open(p) as im:
                self.assertEqual(im.size, (size, size), name)
        with Image.open(ROOT / "static" / "logo-osint-256.png") as im:
            self.assertEqual(im.convert("RGBA").getpixel((0, 0))[3], 0)

    def test_logo_in_header_login_welcome_guide_favicon(self):
        for cls in ("brand-logo", "auth-logo", "welcome-logo", "guide-logo"):
            self.assertIn(cls, HTML)
            self.assertIn("." + cls, CSS)
        self.assertGreaterEqual(HTML.count("OSINT Investigator"), 4)
        self.assertIn("/static/favicon-32.png", HTML)
        self.assertIn("/static/favicon-16.png", HTML)
        self.assertIn("srcset=", HTML)

    def test_logo_in_reports_and_readme(self):
        case = {"title": "DEMO", "reference": "", "status": "ανοικτή",
                "created_at": "2026-12-24", "created_by": "demo",
                "legal_basis": "", "description": ""}
        html = reports.report_html(case, [], [], [], [], lang="el")
        self.assertIn("data:image/png;base64,", html)
        self.assertIn("OSINT Investigator", html)
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("static/logo-osint-256.png", readme)
        self.assertIn("OSINT Investigator", readme)

    def test_version_and_whats_new(self):
        self.assertEqual(VERSION, "2.31.21")
        self.assertIn("/static/app.js?v=2.31.21", HTML)
        self.assertIn("/static/styles.css?v=2.31.21", HTML)
        self.assertIn("v2.31.21", str(guide.guide_view("el")))
        self.assertIn("v2.31.21", str(guide.guide_view("en")))
        self.assertIn("Version 2.31.21",
                      (ROOT / "README.md").read_text(encoding="utf-8"))
        self.assertIn("## 2.31.21",
                      (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
