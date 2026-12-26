"""v2.31.15: investigator chooses search type; autodetect only suggests."""
import asyncio
import os
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="osint-test29-"))
os.environ["MONITORING_SCHEDULER"] = "false"

from app import guide, lookups  # noqa: E402
from app.paths import VERSION  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
JS = (ROOT / "static/app.js").read_text(encoding="utf-8")
HTML = (ROOT / "static/index.html").read_text(encoding="utf-8")


class TypeChoiceTests(unittest.TestCase):
    def test_greek_name_is_person_backend(self):
        for t in ("ΠΑΠΑΔΟΠΟΥΛΟΣ", "παπαδόπουλος", "Παπαδόπουλος",
                  "Γιώργος Παπαδόπουλος", "Papadopoulos", "PAPADOPOULOS"):
            self.assertEqual(lookups.detect_type(t), "person", t)

    def test_explicit_person_not_overridden(self):
        r = asyncio.run(lookups.investigate("ΠΑΠΑΔΟΠΟΥΛΟΣ", "person"))
        self.assertEqual(r["type"], "person")

    def test_autodetect_greek_name_no_username_error(self):
        r = asyncio.run(lookups.investigate("ΠΑΠΑΔΟΠΟΥΛΟΣ", None))
        self.assertEqual(r["type"], "person")

    def test_explicit_username_respected_with_hint(self):
        with self.assertRaises(lookups.LookupError_) as cm:
            asyncio.run(lookups.investigate("ΠΑΠΑΔΟΠΟΥΛΟΣ", "username"))
        self.assertIn("Όνομα / Εταιρεία", str(cm.exception))

    def test_frontend_choice_locks_and_suggestion(self):
        self.assertIn("let explicitType", JS)
        self.assertIn("chosen_type", JS)
        self.assertIn("Πρόταση: {type}", JS)
        self.assertIn("explicitType = c.type", JS)
        self.assertIn("data-choose-type", JS)
        self.assertIn("isAmbiguousNameUsername", JS)
        self.assertIn("type_mismatch_name", JS)
        # Greek range in frontend detector => person
        self.assertIn(r"\p{L}\p{M}", JS)

    def test_version_and_cache_busting(self):
        self.assertEqual(VERSION, "2.31.24")
        self.assertIn("/static/app.js?v=2.31.24", HTML)
        self.assertIn("/static/styles.css?v=2.31.24", HTML)
        self.assertIn("v2.31.24", guide.guide_view("el")["sections"][-1]["body"]
                      if False else str(guide.guide_view("el")))
        self.assertIn("Version 2.31.24",
                      (ROOT / "README.md").read_text(encoding="utf-8"))
        self.assertIn("## 2.31.24",
                      (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()


class UnicodeNameTests(unittest.TestCase):
    EXAMPLES = ["ΠΑΠΑΔΟΠΟΥΛΟΣ", "Иванов", "иванов", "محمد", "כהן",
                "王小明", "田中", "김민준", "Հակոբյան", "გიორგი",
                "José", "Łukasz", "Müller", "Νίκος-Μαρία"]

    def test_all_scripts_person_backend(self):
        for t in self.EXAMPLES:
            self.assertEqual(lookups.detect_type(t), "person", t)

    def test_frontend_unicode_letters(self):
        self.assertIn(r"\p{L}\p{M}", JS)

    def test_transliteration_where_safe(self):
        from app.social import transliterate_variants
        self.assertEqual(transliterate_variants("Иванов"), ["ivanov"])
        self.assertEqual(transliterate_variants("Հակոբյան"), ["hakobyan"])
        self.assertEqual(transliterate_variants("გიორგი"), ["giorgi"])
        self.assertEqual(transliterate_variants("Łukasz"), ["lukasz"])
        # CJK/kana/Hangul: exact only, no invented romanisation
        self.assertEqual(transliterate_variants("王小明"), [])
        self.assertEqual(transliterate_variants("김민준"), [])

    def test_exact_query_cjk_and_cyrillic(self):
        from app import social
        r = asyncio.run(social.lookup_person("王小明"))
        self.assertIn('"王小明"', r["name_queries"])
        r = asyncio.run(social.lookup_person("Иван Иванов"))
        self.assertIn('"Иван Иванов"', r["name_queries"])
        self.assertTrue(any("Ivanov" in q for q in r["name_queries"]))
