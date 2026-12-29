import pathlib, re, unittest
CSS = pathlib.Path(__file__).resolve().parent.parent.joinpath("static/styles.css").read_text(encoding="utf-8")
class FullWidthLayout(unittest.TestCase):
    def test_no_narrow_centred_column(self):
        self.assertNotIn("1560px", CSS)
        self.assertIn("--page-max: 2560px", CSS)
    def test_main_footer_settings_fluid(self):
        for sel in ("main {", "footer {", "#settingsview {"):
            block = CSS[CSS.index(sel):CSS.index("}", CSS.index(sel))]
            self.assertIn("max-width: var(--page-max)", block, sel)
            self.assertIn("width: 100%", block, sel)
    def test_sidebar_scales(self):
        self.assertIn("clamp(320px, 22vw, 420px)", CSS)
    def test_mobile_full_width(self):
        self.assertIn("grid-template-columns: minmax(0,1fr); padding: .7rem .65rem 1rem", CSS)
if __name__ == "__main__":
    unittest.main()
