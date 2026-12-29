"""Mobile-first (v2.4.2) + light PWA guards.

Static checks only: bottom nav, touch targets, 16px inputs, stacked
report/audit cards, graph list fallback, manifest/icons, and the deliberate
absence of a service worker (no caching of API/auth/case data).
"""
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
STATIC = ROOT / "static"


class MobilePwaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.index = (STATIC / "index.html").read_text(encoding="utf-8")
        cls.css = (STATIC / "styles.css").read_text(encoding="utf-8")
        cls.js = (STATIC / "app.js").read_text(encoding="utf-8")

    def test_pwa_meta_and_manifest_link(self):
        self.assertIn('rel="manifest"', self.index)
        self.assertIn('name="theme-color"', self.index)
        self.assertIn("viewport-fit=cover", self.index)
        self.assertIn("apple-touch-icon", self.index)
        self.assertIn("apple-mobile-web-app-capable", self.index)

    def test_manifest_and_icons_exist(self):
        manifest = json.loads((STATIC / "manifest.webmanifest").read_text(encoding="utf-8"))
        self.assertEqual(manifest["display"], "standalone")
        self.assertEqual(manifest["theme_color"], "#0b0f14")
        sizes = {icon["sizes"] for icon in manifest["icons"]}
        self.assertIn("192x192", sizes)
        self.assertIn("512x512", sizes)
        for icon in manifest["icons"]:
            path = STATIC / Path(icon["src"]).name
            self.assertTrue(path.exists(), f"missing icon {path}")
            self.assertGreater(path.stat().st_size, 500)
        self.assertTrue((STATIC / "apple-touch-icon.png").exists())

    def test_no_service_worker(self):
        # Deliberate: never cache API/auth/case data on investigator phones.
        self.assertNotIn("serviceWorker", self.js)
        self.assertNotIn("serviceWorker", self.index)
        self.assertFalse(list(STATIC.glob("*service*worker*")))
        self.assertFalse((STATIC / "sw.js").exists())

    def test_bottom_nav_sections(self):
        self.assertIn('class="bottomnav"', self.index)
        for view in ("home", "cases", "recent", "activity", "tools"):
            self.assertIn(f'data-view-btn="{view}"', self.index)
        for section in ("section-new", "section-cases", "section-recent",
                        "section-search", "section-export",
                        "section-dashboard", "section-capture"):
            self.assertIn(f'id="{section}"', self.index)
        self.assertIn("safe-area-inset-bottom", self.css)
        self.assertIn("function showView(", self.js)

    def test_mobile_css_guards(self):
        for bp in ("max-width: 900px", "max-width: 640px", "max-width: 420px"):
            self.assertIn(bp, self.css)
        self.assertIn("overflow-x: clip", self.css)
        self.assertIn("font-size: 16px", self.css)       # no iOS auto-zoom
        self.assertIn("min-height: 48px", self.css)      # touch targets
        self.assertIn("table.report-table", self.css)    # stacked cards
        self.assertIn("table.audit-table", self.css)
        self.assertIn(".entityitem", self.css)           # graph list fallback
        self.assertIn("graph_view_list", self.js)
        self.assertIn("report-table", self.js)
        self.assertIn("audit-table", self.js)


if __name__ == "__main__":
    unittest.main()
