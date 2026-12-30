"""Extended username platforms (app/platforms.py).

The fixtures hold what each automatic site answered to an existing and to a
made-up username when the catalogue was verified, with synthetic names.
No test calls a live site.
"""
import asyncio
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock
from urllib.parse import urlsplit

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="osint-platforms-"))

from app import i18n, modules, platforms, reports  # noqa: E402

FIXTURES = json.loads((Path(__file__).parent / "fixtures" / "platforms.json")
                      .read_text(encoding="utf-8"))
AUTO = [s for s in platforms.catalogue() if s["tier"] == "auto"]


def _classify(site: dict, username: str, answer: dict) -> str:
    return platforms.classify(site, username, answer["status"],
                              answer["location"], answer["body"])


class Catalogue(unittest.TestCase):
    def test_well_over_150_platforms_in_total(self):
        self.assertGreaterEqual(len(AUTO), 150)
        names = [s["name"] for s in platforms.catalogue()]
        self.assertEqual(len(names), len(set(names)))
        for site in platforms.catalogue():
            self.assertEqual(urlsplit(site["url"]).scheme in ("http", "https"),
                             True, site["name"])

    def test_every_automatic_site_has_both_recorded_answers(self):
        self.assertEqual(sorted(FIXTURES), sorted(s["name"] for s in AUTO))

    def test_present_is_found_and_missing_is_not(self):
        for site in AUTO:
            answers = FIXTURES[site["name"]]
            self.assertEqual(
                _classify(site, "demo_user", answers["present"]), "found",
                site["name"])
            self.assertEqual(
                _classify(site, "nobody_here", answers["missing"]),
                "not-found", site["name"])

    def test_blocks_and_surprises_are_unknown(self):
        for site in AUTO:
            for status, location, body in ((429, "", ""), (403, "", "denied"),
                                           (503, "", ""),
                                           (302, "https://x.test/login", ""),
                                           (200, "", "just a moment")):
                self.assertEqual(
                    platforms.classify(site, "demo_user", status, location,
                                       body), "unknown", site["name"])

    def test_username_rules(self):
        site = {"url": "https://{u}.example.org", "pattern": r"^[a-z.]+$"}
        self.assertTrue(platforms.accepts(site, "alice"))
        self.assertFalse(platforms.accepts(site, "al.ice"))  # not one label
        self.assertFalse(platforms.accepts(site, "Alice9"))  # pattern


class Scan(unittest.TestCase):
    SITES = tuple({"name": name, "url": f"https://{name}.test/{{u}}",
                   "tier": "auto", "verified": "2026-12-30"}
                  for name in ("honest", "everyone", "broken", "absent"))

    def scan(self, username: str) -> dict:
        async def fetch(_client, site, name):
            if site["name"] == "broken":
                raise TimeoutError
            if site["name"] == "everyone" or (
                    site["name"] == "honest" and name == username):
                return 200, "", f"<h1>{name}</h1>"
            return 404, "", ""
        with mock.patch.object(platforms, "fetch", fetch), \
                mock.patch.object(platforms, "catalogue", lambda: self.SITES), \
                mock.patch.object(modules, "allowed", lambda _m: True):
            return asyncio.run(platforms.extended_lookup(None, username))

    def test_a_site_that_finds_anyone_is_unknown(self):
        result = self.scan("alice")
        by_label = {i["label"]: i for i in result["items"]}
        self.assertEqual(by_label["honest"]["status"], "found")
        self.assertNotIn("everyone", by_label)
        self.assertEqual(by_label["Άγνωστο (2)"]["value"], "everyone, broken")
        self.assertEqual(by_label["Δεν βρέθηκε (1)"]["value"], "absent")
        self.assertEqual(result["status"]["detail"], "2/4 απάντησαν")
        self.assertEqual(
            i18n.translate_text(result["summary"], "en"),
            "extended check: 1 profiles on 4 further sites")

    def test_time_budget_turns_slow_sites_into_unknown(self):
        async def slow(_client, _site, _name):
            await asyncio.sleep(5)
        with mock.patch.object(platforms, "fetch", slow), \
                mock.patch.object(platforms, "catalogue", lambda: self.SITES), \
                mock.patch.object(platforms, "TIME_BUDGET_SECONDS", 0.05):
            outcome = asyncio.run(platforms.check_all(None, "alice"))
        self.assertEqual(len(outcome["unknown"]), len(self.SITES))

    def test_switched_off_module_does_nothing(self):
        with mock.patch.object(modules, "allowed", lambda _m: False):
            result = asyncio.run(platforms.extended_lookup(None, "alice"))
        self.assertEqual((result["items"], result["links"], result["status"]),
                         ([], [], None))


class FirstScreen(unittest.TestCase):
    def test_name_lists_are_marked_compact(self):
        rows = platforms._summary_items("Δεν βρέθηκε", "not-found",
                                        platforms.catalogue()[:60])
        self.assertEqual([row["compact"] for row in rows], [True, True])


class Exports(unittest.TestCase):
    """Hundreds of site names and links must not trip the residual check."""

    def test_protected_pdf_with_every_platform(self):
        user = "demo.person42"
        sites = platforms.catalogue()
        items = [{"label": s["name"], "value": platforms.profile_url(s, user),
                  "url": platforms.profile_url(s, user), "status": "found"}
                 for s in sites if s["tier"] == "auto"]
        items += platforms._summary_items("Δεν βρέθηκε", "not-found",
                                          list(sites))
        links = [{"label": s["name"], "url": platforms.profile_url(s, user)}
                 for s in sites if s["tier"] == "manual"]
        investigation = {
            "id": 1, "type": "username", "target": user, "created_at": "",
            "created_by": "tester", "confidence": "ανεπιβεβαίωτο",
            "result": {"type": "username", "target": user, "summary": "demo",
                       "sections": [
                           {"title": "Προφίλ", "items": items, "links": []},
                           {"title": "Έλεγχοι", "items": [], "links": links}],
                       "caveats": [], "sources": []}}
        case = {"title": "Demo", "status": "ανοιχτή", "created_at": "",
                "created_by": "tester"}
        for mode in ("partial", "strict"):
            for lang in ("el", "en"):
                pdf = reports.report_pdf(case, [investigation], [], [],
                                         lang=lang, protection=mode)
                self.assertTrue(pdf.startswith(b"%PDF"), (mode, lang))


if __name__ == "__main__":
    unittest.main()
