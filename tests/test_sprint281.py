"""v2.31.10: API-key cards redesign (no wide table, no clipped actions)."""
import os
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="osint-test281-"))
os.environ.setdefault("AUTH_ENABLED", "true")
os.environ["MONITORING_SCHEDULER"] = "false"

from app import guide  # noqa: E402
from app.paths import VERSION  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
JS = (ROOT / "static/app.js").read_text(encoding="utf-8")
CSS = (ROOT / "static/styles.css").read_text(encoding="utf-8")
HTML = (ROOT / "static/index.html").read_text(encoding="utf-8")


class CardsUiTest(unittest.TestCase):
    def test_cards_not_table(self):
        for token in ("apikey-card", "apikey-grid", "apikey-state-",
                      "apiKeyPlanShort", "apiKeyUsageShort",
                      "apikey_remaining_short", "apikey_details",
                      "Λεπτομέρειες πλάνου & ορίου",
                      "Plan & quota details",
                      'data-apikey-row=', "data-apikey-filter=",
                      "data-apikey-search", "data-apikey-save=",
                      "data-apikey-test=", "data-apikey-delete="):
            self.assertIn(token, JS)
        # the old wide table is gone from the overview markup
        self.assertNotIn("apikey-table", JS)
        self.assertNotIn("apikey-head", JS)
        self.assertNotIn(".apikey-table", CSS)
        self.assertNotIn(".apikey-row", CSS)

    def test_details_closed_and_compact_css(self):
        # full plan/quota only inside a closed <details>
        self.assertIn('<details class="apikey-details">', JS)
        self.assertNotIn('<details class="apikey-details" open', JS)
        self.assertIn("tierLine(pr)", JS)
        self.assertIn('usageHtml(pr.usage, editable && scope === "central")', JS)
        for token in (".apikey-grid", "minmax(min(100%, 340px), 1fr)",
                      ".apikey-card.apikey-state-tested",
                      ".apikey-card.apikey-state-untested",
                      ".apikey-card.apikey-state-missing",
                      ".apikey-btns", ".apikey-plan-short",
                      "-webkit-line-clamp: 2",
                      "@media (max-width: 640px)",
                      "grid-template-columns: minmax(0, 1fr);"):
            self.assertIn(token, CSS)

    def test_version_and_docs(self):
        self.assertEqual(VERSION, "2.31.10")
        self.assertIn("v2.31.10", str(guide.guide_view("el")))
        self.assertIn("v2.31.10", str(guide.guide_view("en")))
        self.assertIn("Version 2.31.10",
                      (ROOT / "README.md").read_text(encoding="utf-8"))
        self.assertIn("## 2.31.10",
                      (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"))
        self.assertIn("/static/styles.css?v=2.31.10", HTML)
        self.assertIn("/static/app.js?v=2.31.10", HTML)


if __name__ == "__main__":
    unittest.main()
