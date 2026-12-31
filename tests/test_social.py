"""Social sprint tests (v2.6.0). Network mocked."""
import asyncio
import unittest
from unittest.mock import AsyncMock, patch

from app import entities, lookups, reports, social


class TransliterationTests(unittest.TestCase):
    def test_papadopoulos_variants(self):
        variants = social.transliterate_variants("Παπαδόπουλος")
        self.assertEqual(variants[0], "papadopoulos")
        self.assertIn("papadopulos", variants)

    def test_digraphs(self):
        self.assertEqual(social.transliterate_variants("Μπαμπης")[0], "babis")
        self.assertIn("mpabis", social.transliterate_variants("Μπαμπης", 8))
        self.assertEqual(social.transliterate_variants("Ξένος")[0], "xenos")
        self.assertEqual(social.transliterate_variants("Ψαρράς")[0], "psarras")
        self.assertEqual(social.transliterate_variants("Τζαβέλλας")[0], "tzavellas")
        self.assertEqual(social.transliterate_variants("Χρήστος")[0], "christos")

    def test_latin_passthrough(self):
        self.assertEqual(social.transliterate_variants("John"), ["john"])

    def test_person_usernames(self):
        names = social.person_usernames("Γιώργος", "Παπαδόπουλος")
        self.assertIn("giorgos.papadopoulos", names)
        self.assertIn("gpapadopoulos", names)

    def test_username_variants(self):
        variants = social.username_variants("john.doe")
        self.assertIn("johndoe", variants)
        self.assertNotIn("john.doe", variants)


class PersonDetectTests(unittest.TestCase):
    def test_detect_person_and_company(self):
        self.assertEqual(lookups.detect_type("Γιώργος Παπαδόπουλος"), "person")
        self.assertEqual(lookups.detect_type("Γιώργος Παπαδόπουλος | Αθήνα"), "person")
        self.assertEqual(lookups.detect_type("Παπαδόπουλος ΑΕ"), "company")
        self.assertEqual(lookups.detect_type("torvalds"), "username")

    def test_parse_person(self):
        parsed = social.parse_person_target("Γιώργος Παπαδόπουλος | Αθήνα | Ιατρός | 40-50")
        self.assertEqual(parsed["city"], "Αθήνα")
        self.assertEqual(parsed["profession"], "Ιατρός")
        self.assertEqual(parsed["age"], "40-50")

    def test_lookup_person_links_and_caveats(self):
        with patch("app.registry.diavgeia_items",
                   new=AsyncMock(return_value=[])):
            result = asyncio.run(social.lookup_person(
                "Γιώργος Παπαδόπουλος | Αθήνα"))
        self.assertEqual(result["type"], "person")
        self.assertIn("Papadopoulos", result["summary"])
        all_links = [l["url"] for sec in result["sections"] for l in sec["links"]]
        self.assertTrue(any("facebook.com/search" in u for u in all_links))
        self.assertTrue(any("tiktok.com/search" in u for u in all_links))
        self.assertTrue(any("ομωνύμων" in c for c in result["caveats"]))
        self.assertIn({"type": "person", "value": "Γιώργος Παπαδόπουλος"},
                      result["entities"])
        self.assertTrue(any(e["type"] == "username" for e in result["entities"]))

    def test_interpol_manual_link(self):
        for lang, label in (("el", "Ερυθρές αγγελίες της INTERPOL (χειροκίνητος έλεγχος)"),
                            ("en", "INTERPOL Red Notices (manual check)")):
            with patch("app.registry.diavgeia_items", new=AsyncMock(return_value=[])):
                result = asyncio.run(lookups.investigate("Iris Samplev", "person", lang=lang))
            links = [link for section in result["sections"] for link in section["links"]
                     if "interpol" in link["url"].lower()]
            self.assertEqual(links, [{"label": label, "url":
                "https://www.interpol.int/How-we-work/Notices/Red-Notices/View-Red-Notices"}])

    def test_person_en_no_greek_chrome(self):
        with patch("app.registry.diavgeia_items",
                   new=AsyncMock(return_value=[])):
            result = asyncio.run(lookups.investigate(
                "Γιώργος Παπαδόπουλος", "person", lang="en"))
        titles = " ".join(sec["title"] for sec in result["sections"])
        self.assertNotRegex(titles, r"[Α-Ωα-ω]")
        self.assertIn("Name:", result["summary"])


class UsernameGroupingTests(unittest.TestCase):
    def test_platform_counts_and_manual(self):
        self.assertEqual(len(lookups.PLATFORMS), 13)
        manual = " ".join(label for label, _ in lookups.MANUAL_PROFILE_LINKS)
        for name in ("Facebook", "Threads", "VK", "Linktree", "OnlyFans"):
            self.assertIn(name, manual)

    def test_grouping_and_variants(self):
        async def fake_check(client, name, url, reliable):
            status = "found" if name == "GitHub" else (
                "not-found")
            return {"label": name, "value": status, "status": status, "url": url}

        with patch.object(lookups, "_check_profile", side_effect=fake_check), \
             patch("app.deep.username_metadata_items",
                   new=AsyncMock(return_value=[])), \
             patch("app.social.social_metadata_items",
                   new=AsyncMock(return_value=([], []))), \
             patch.object(lookups, "_get_json",
                          new=AsyncMock(return_value={"name": "Test"})):
            result = asyncio.run(lookups.lookup_username("john.doe"))
        titles = [sec["title"] for sec in result["sections"]]
        self.assertTrue(any(t.startswith("Επιβεβαιωμένα") for t in titles))
        self.assertFalse(any(t.startswith("Πιθανά") for t in titles))
        self.assertTrue(any("Παραλλαγές" in t for t in titles))
        self.assertTrue(any(e["value"] == "johndoe"
                            for e in result["entities"]))


class MetadataParseTests(unittest.TestCase):
    def test_social_metadata_mocked(self):
        class Resp:
            def __init__(self, status, data=None, text=""):
                self.status_code = status
                self._data = data or {}
                self.text = text

            def json(self):
                return self._data

        async def fake_get(url, **kw):
            if "bsky" in url:
                return Resp(200, {"displayName": "John Doe",
                                  "description": "hi https://example.org/me a@b.gr",
                                  "followersCount": 10, "postsCount": 3,
                                  "createdAt": "2023-01-01T00:00:00Z"})
            if "mastodon" in url:
                return Resp(200, {"display_name": "John", "note": "hi https://example.org/me",
                                  "followers_count": 2, "created_at": "2023-01-01T00:00:00Z",
                                  "url": "https://mastodon.social/@john", "fields": []})
            if "chess" in url:
                return Resp(200, {"name": "John", "followers": 5,
                                  "joined": 1600000000,
                                  "url": "https://www.chess.com/member/john"})
            if "t.me" in url:
                return Resp(200, text='<meta property="og:title" content="John D">'
                                      '<meta property="og:description" content="bio">')
            return Resp(404)

        async def fake_post(url, **kw):
            return Resp(200, {"data": [{"id": 42, "displayName": "JohnR"}]})

        caveats = []
        with patch("httpx.AsyncClient.get", side_effect=fake_get), \
             patch("httpx.AsyncClient.post", side_effect=fake_post):
            items, ents = asyncio.run(
                social.social_metadata_items("john", caveats))
        labels = [i["label"] for i in items]
        # Bluesky is read from its official public API, which says "Profile
        # not found" for a missing handle. Telegram is read from the public
        # channel preview; a page without one is never a finding.
        self.assertTrue(any("Bluesky" in l for l in labels))
        self.assertTrue(all(i["status"] == "unknown" for i in items
                            if "Telegram" in i["label"]))
        self.assertTrue(any("Chess" in l for l in labels))
        self.assertFalse(any("Roblox" in l for l in labels))  # Roblox: auto confirmed only (v1.0.0)
        self.assertTrue(any(e["type"] == "domain" for e in ents))


class IntegrationTests(unittest.TestCase):
    def test_entities_profile_patterns(self):
        found = entities.extract_entities(
            "δες https://linktr.ee/johndoe και https://vk.com/id12345x")
        usernames = [e["value"] for e in found if e["type"] == "username"]
        self.assertIn("johndoe", usernames)

    def test_normalize_person(self):
        self.assertEqual(
            entities.normalize_target("person", "  Γιώργος   Παπαδόπουλος "),
            "γιώργοσ παπαδόπουλοσ")

    def test_redaction_handle(self):
        masked = reports.mask_identifiers("προφίλ @johndoe και email a@b.gr")
        self.assertIn("@j***", masked)
        self.assertNotIn("johndoe", masked)


if __name__ == "__main__":
    unittest.main()
