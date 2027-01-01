"""The user guide: privacy, licence and AI statements, and the docs copies."""
from __future__ import annotations

import unittest
from pathlib import Path

from app import guide
from tools import export_guide

ROOT = Path(__file__).resolve().parent.parent


def _section(lang: str, section_id: str) -> str:
    sections = guide.guide_view(lang)["sections"]
    return str(next(s for s in sections if s["id"] == section_id))


class GuideStatements(unittest.TestCase):
    def test_privacy_notice_names_third_party_transfers(self):
        for lang in ("el", "en"):
            text = _section(lang, "privacy")
            self.assertIn("Hudson Rock", text, lang)
            self.assertIn("DEMO", text, lang)

    def test_licence_and_ai_statement(self):
        notice = (ROOT / "NOTICE").read_text(encoding="utf-8")
        for lang in ("el", "en"):
            text = _section(lang, "licence-ai")
            self.assertIn("EUPL-1.2", text, lang)
            self.assertIn("AI", text, lang)
            # The guide quotes the notice; it must not invent its own.
            self.assertIn("Copyright (c) 2026 TomReb3l", text, lang)
            self.assertIn("Copyright (c) 2026 TomReb3l", notice)

    def test_alert_email_text_does_not_promise_a_case_title(self):
        self.assertNotIn("contains only the case title", _section("en", "watch"))

    def test_deletion_answer_matches_the_api(self):
        self.assertNotIn("Not manually", _section("en", "faq"))


class DocsCopies(unittest.TestCase):
    def test_docs_match_the_in_app_guide(self):
        for lang, path in export_guide.FILES.items():
            self.assertEqual(
                path.read_text(encoding="utf-8"), export_guide.render(lang),
                f"{path.name} is stale: run python tools/export_guide.py")

    def test_unknown_block_type_is_rejected(self):
        with self.assertRaises(ValueError):
            export_guide._block("video", "x")


if __name__ == "__main__":
    unittest.main()
