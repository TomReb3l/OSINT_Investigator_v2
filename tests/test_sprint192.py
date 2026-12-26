"""v2.20.1: aesthetic alignment — design tokens, equal row heights,
visible filter labels, aligned checkboxes. CSS-only regression checks."""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
CSS = (ROOT / "static/styles.css").read_text(encoding="utf-8")


class AlignmentTokens(unittest.TestCase):
    def test_design_tokens(self):
        for token in ("--space-1:", "--space-6:", "--control-h: 44px",
                      "--control-h-lg: 56px", "--card-pad:"):
            self.assertIn(token, CSS)

    def test_one_control_height(self):
        self.assertIn("button, input, select { min-height: var(--control-h); }", CSS)
        self.assertIn("#target, #run { min-height: var(--control-h-lg)", CSS)
        self.assertIn(".header-controls button, .header-controls select,", CSS)

    def test_checkbox_fixed_square_aligned(self):
        self.assertIn('input[type="checkbox"], input[type="radio"] {', CSS)
        self.assertIn("width: 22px; height: 22px; min-height: 22px; flex: 0 0 22px;", CSS)
        self.assertIn('label:has(> input[type="checkbox"])', CSS)

    def test_case_filters_grid_visible_labels(self):
        block = CSS[CSS.index(".case-filters { display: grid;"):]
        self.assertIn("grid-template-columns: 1fr 1fr;", block[:200])
        self.assertIn(".case-filters #case_filter_tag { grid-column: 1 / -1; }", CSS)

    def test_history_filters_grid(self):
        self.assertIn(".filters-box .row { display: grid;", CSS)
        self.assertIn("repeat(auto-fit, minmax(190px, 1fr))", CSS)

    def test_tabs_equal_grid_and_modules_two_columns(self):
        self.assertIn("repeat(auto-fit, minmax(168px, 1fr))", CSS)
        self.assertIn("#modulelist { grid-template-columns: 1fr 1fr; }", CSS)

    def test_case_row_one_baseline(self):
        self.assertIn(".case-row { display: grid;", CSS)
        self.assertIn(".case-row select, .case-row button { min-height: 48px; height: 48px;", CSS)

    def test_version_2192(self):
        from app.paths import VERSION
        self.assertEqual(VERSION, "2.31.23")
        self.assertIn("Version 2.31.23", (ROOT / "README.md").read_text(encoding="utf-8"))
        self.assertIn("## 2.31.23", (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"))
        wf = (ROOT / ".github/workflows/build-local.yml").read_text(encoding="utf-8")
        self.assertIn("tools/release_tools.py preflight", wf)  # BUILD-004 shared naming


if __name__ == "__main__":
    unittest.main()
