import unittest
from pathlib import Path

from app import guide
from app.paths import VERSION

ROOT = Path(__file__).resolve().parents[1]
JS = (ROOT / "static/app.js").read_text(encoding="utf-8")
HTML = (ROOT / "static/index.html").read_text(encoding="utf-8")
CSS = (ROOT / "static/styles.css").read_text(encoding="utf-8")


class Sprint316MinorUiTests(unittest.TestCase):
    def test_reverse_photo_preview_decodes(self):
        self.assertIn("async function rphotoPreview(file, suppliedDataUrl", JS)
        self.assertIn("await img.decode()", JS)
        self.assertIn("img.naturalWidth", JS)
        self.assertIn("rphoto_preview_ready", JS)
        self.assertIn("rphoto_preview_failed", JS)
        self.assertIn("readAsDataURL(file)", JS)
        self.assertIn('id="rphoto_preview_status"', HTML)
        # Sample/crop wait for decode before scroll/analysis.
        self.assertGreaterEqual(JS.count("await rphotoPreview(file"), 2)

    def test_nav_centred_no_empty_half(self):
        self.assertIn("main[data-view] .mainnav{width:fit-content;max-width:100%;margin-inline:auto;", CSS)
        self.assertIn("justify-content:center;align-content:center}", CSS)
        self.assertIn(".bottomnav button{flex:1 1 0;min-width:0}", CSS)

    def test_settings_back_to_research(self):
        self.assertIn('$("settingsback").onclick = () => closeSettings(true, true);', JS)
        self.assertIn("settingsReturnState", JS)
        self.assertIn("closeSettings(false, true);", JS)

    def test_no_duplicate_demo_banners(self):
        # One global banner; local notes are short and section-specific.
        self.assertEqual(JS.count('t("demo_ephemeral_banner")'), 1)  # one renderDemoBanner() source
        for key in ("demo_social_note", "demo_darkweb_note", "demo_quick_note", "demo_result_banner"):
            self.assertIn(key, JS)
        self.assertNotIn("demo-api-banner", JS)

    def test_social_button_always_resets(self):
        self.assertIn("async function runSocialSearch()", JS)
        self.assertIn("await runInvestigation(false, ctx);", JS)
        social = JS[JS.index("async function runSocialSearch()"):JS.index('if ($("social_run"))')]
        self.assertIn("} finally {", social)
        self.assertIn("settleRunButtons(ctx)", social)
        self.assertIn('labelKey: "social_run"', JS)

    def test_version_guide_changelog(self):
        self.assertEqual(VERSION, "2.31.22")
        self.assertIn("v2.31.22", HTML)
        self.assertIn("styles.css?v=2.31.22", HTML)
        self.assertIn("app.js?v=2.31.22", HTML)
        self.assertIn("Version 2.31.22", (ROOT / "README.md").read_text(encoding="utf-8"))
        self.assertIn("## 2.31.22", (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"))
        wf = (ROOT / ".github/workflows/build-local.yml").read_text(encoding="utf-8")
        self.assertIn("tools/release_tools.py preflight", wf)  # BUILD-004 shared naming
        for lang in ("el", "en"):
            self.assertIn("v2.31.22", str(guide.guide_view(lang)))


if __name__ == "__main__":
    unittest.main()
