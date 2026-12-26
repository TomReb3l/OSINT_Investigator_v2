"""v2.26.0 bare name/surname search: ΠΑΠΑΔΟΠΟΥΛΟΣ is a person, not a
username error; card forces person; simple flow queries."""
import asyncio
import pathlib
import unittest

from app import lookups, social
from app.paths import VERSION

ROOT = pathlib.Path(__file__).resolve().parent.parent
JS = (ROOT / "static" / "app.js").read_text(encoding="utf-8")


class DetectNameTests(unittest.TestCase):
    def test_bare_names_are_person(self):
        for target in ("ΠΑΠΑΔΟΠΟΥΛΟΣ", "παπαδόπουλος", "Παπαδόπουλος",
                       "Γιώργος Παπαδόπουλος", "Papadopoulos", "PAPADOPOULOS",
                       "Giorgos Papadopoulos", "O'Brien", "Jean-Luc",
                       "Μαρία-Ελένη Παπαδοπούλου"):
            self.assertEqual(lookups.detect_type(target), "person", target)

    def test_lowercase_latin_stays_username(self):
        for target in ("torvalds", "demo-investigator", "user_1"):
            self.assertEqual(lookups.detect_type(target), "username", target)

    def test_company_unchanged(self):
        self.assertEqual(lookups.detect_type("Παπαδόπουλος ΑΕ"), "company")

    def test_js_mirror_and_card_forces_person(self):
        self.assertIn('id: "person", type: "person"', JS)
        self.assertIn("bare name/surname = person", JS)
        self.assertIn('"person","company"', JS)
        self.assertIn("data-name-narrow", JS)
        self.assertIn("flow_namesake_warn", JS)


class PersonLookupTests(unittest.TestCase):
    def test_surname_only_queries_and_usernames(self):
        r = asyncio.run(social.lookup_person("ΠΑΠΑΔΟΠΟΥΛΟΣ"))
        self.assertEqual(r["type"], "person")
        self.assertIn('"ΠΑΠΑΔΟΠΟΥΛΟΣ"', r["name_queries"])
        self.assertTrue(any("Papadopoulos" in q for q in r["name_queries"]))
        labels = [i["label"] for i in r["sections"][0]["items"]]
        self.assertIn("Όνομα/επώνυμο", labels)
        links = [l["label"] for sec in r["sections"] for l in sec["links"]]
        self.assertTrue(any("DuckDuckGo" in x for x in links))
        self.assertTrue(any("Facebook" in x for x in links))
        self.assertTrue(any("ομωνύμων" in c for c in r["caveats"]))

    def test_full_name_reversed_and_narrowing(self):
        r = asyncio.run(social.lookup_person("Γιώργος Παπαδόπουλος | Πόλη"))
        self.assertIn('"Παπαδόπουλος Γιώργος"', r["name_queries"])
        self.assertTrue(any("Giorgos Papadopoulos" in q
                            for q in r["name_queries"]))
        values = [i["value"] for i in r["sections"][0]["items"]]
        self.assertTrue(any("Πόλη" in v for v in values))


class VersionTests(unittest.TestCase):
    def test_version_251(self):
        self.assertEqual(VERSION, "2.31.19")
        self.assertIn("Version 2.31.19",
                      (ROOT / "README.md").read_text(encoding="utf-8"))
        self.assertIn("## 2.31.19",
                      (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
