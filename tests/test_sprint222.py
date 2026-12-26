"""v2.26.0 layout: no empty sidebar column, versioned static assets."""
import os
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CSS = (ROOT / "static/styles.css").read_text(encoding="utf-8")
HTML = (ROOT / "static/index.html").read_text(encoding="utf-8")
TAIL = CSS[CSS.index("/* v2.22.2 layout fix"):]


class TestLayout222(unittest.TestCase):
    def test_single_column_areas_every_view(self):
        self.assertIn("main[data-view]{", TAIL)
        self.assertIn("grid-template-columns:minmax(0,1fr)", TAIL)
        self.assertIn(
            'grid-template-areas:"mainnav" "aside" "content" "bottomnav"',
            TAIL)
        for area in ("mainnav", "aside", "content", "bottomnav"):
            self.assertIn(f"grid-area:{area}", TAIL)

    def test_no_sticky_sidebar_reservation(self):
        self.assertIn("position:static;max-height:none;overflow:visible",
                      TAIL)
        self.assertIn("order:0;width:100%", TAIL)

    def test_home_only_full_width_hero(self):
        self.assertIn('main[data-view="home"] aside', TAIL)
        self.assertIn(
            'main[data-view="home"] .content>:not(#section-new)', TAIL)
        self.assertIn('main[data-view="home"] #section-new{width:100%',
                      TAIL)

    def test_filters_only_in_cases_export_only_in_tools(self):
        self.assertIn(
            'main[data-view="cases"] aside>section:not(#section-cases)',
            TAIL)
        self.assertIn(
            'main[data-view="tools"] aside>section:not(#section-export)',
            TAIL)
        self.assertIn(
            'main[data-view="activity"] .content>:not(#section-dashboard)',
            TAIL)

    def test_versioned_static_assets(self):
        self.assertIn("/static/styles.css?v=2.31.23", HTML)
        self.assertIn("/static/app.js?v=2.31.23", HTML)

    def test_static_no_cache_header(self):
        os.environ.setdefault(
            "DATA_DIR", tempfile.mkdtemp(prefix="osint222-"))
        os.environ.setdefault("MONITORING_SCHEDULER", "false")
        from fastapi.testclient import TestClient
        from app import main
        client = TestClient(main.app)
        for path in ("/", "/static/styles.css?v=2.31.23",
                     "/static/app.js?v=2.31.23"):
            r = client.get(path)
            self.assertEqual(r.status_code, 200, path)
            self.assertEqual(r.headers.get("cache-control"), "no-cache",
                             path)

    def test_version(self):
        from app.paths import VERSION
        self.assertEqual(VERSION, "2.31.23")
        self.assertIn("Version 2.31.23",
                      (ROOT / "README.md").read_text(encoding="utf-8"))
        self.assertIn("## 2.31.23",
                      (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"))
        wf = (ROOT / ".github/workflows/build-local.yml").read_text(
            encoding="utf-8")
        self.assertIn("tools/release_tools.py preflight", wf)  # BUILD-004 shared naming
        self.assertIn("tools/release_tools.py smoke", wf)  # BUILD-002 strict smoke


if __name__ == "__main__":
    unittest.main()
