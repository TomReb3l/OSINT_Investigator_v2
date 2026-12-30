"""Regressions for MUSE RUN 05: shortened wallets, brackets, checklist copy."""
import unittest
from pathlib import Path

from app.redaction import Redactor

APP_JS = (Path(__file__).parent.parent / "static" / "app.js").read_text("utf-8")


class ShortenedWallets(unittest.TestCase):
    SUMMARIES = ("TRX · Tabcdefghijk…abcdef", "TRX · TR7NHqjeKQxG…gjLj6t",
                 "BTC Legacy P2PKH (1…) · 1H2Spjde9d6Y…xf92Ln",
                 "ETH · 0x742d35Cc…f44e99")

    def test_protected_summaries_remove_the_entire_address(self):
        for mode in ("strict", "partial"):
            for summary in self.SUMMARIES:
                with self.subTest(mode=mode, summary=summary):
                    self.assertEqual(Redactor(mode).redact_text(summary),
                                     summary.split(" · ")[0] + " · [wallet removed]")

    def test_prose_with_an_ellipsis_is_untouched(self):
        text = "Transactions…older, BTC Legacy P2PKH (1…)"
        self.assertEqual(Redactor("strict").redact_text(text), text)


class RedactedUrls(unittest.TestCase):
    def test_redacting_twice_does_not_double_the_bracket(self):
        redactor = Redactor("strict")
        once = redactor.redact_text("see https://example.org/qa-finding now")
        self.assertEqual(once, "see https://example.org/[removed] now")
        self.assertEqual(redactor.redact_text(once), once)


class DossierChecklist(unittest.TestCase):
    def test_copy_is_filled_after_the_reload_and_on_language_change(self):
        loader = APP_JS.split("async function loadChecklist()")[1][:900]
        self.assertIn('$("dossier-checklist")', loader)
        set_lang = APP_JS.split("async function setLang(")[1][:1600]
        self.assertIn("loadChecklist()", set_lang)


if __name__ == "__main__":
    unittest.main()
