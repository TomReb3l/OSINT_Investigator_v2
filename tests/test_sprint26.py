"""v2.26.0: extended Dark Web section + Tor guide, mentions only."""
import asyncio
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="osint-test26-"))
os.environ.setdefault("AUTH_ENABLED", "true")
os.environ["MONITORING_SCHEDULER"] = "false"

from app import darkweb, guide, lookups  # noqa: E402
from app.paths import VERSION  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
HTML = (ROOT / "static/index.html").read_text(encoding="utf-8")
JS = (ROOT / "static/app.js").read_text(encoding="utf-8")
CSS = (ROOT / "static/styles.css").read_text(encoding="utf-8")


class DarkwebSectionTests(unittest.TestCase):
    def test_nav_section_and_view(self):
        self.assertEqual(HTML.count('data-view-btn="darkweb"'), 2)
        self.assertIn('id="section-darkweb"', HTML)
        self.assertIn('id="darkweb_target"', HTML)
        self.assertIn('id="darkweb_run"', HTML)
        self.assertIn('"darkweb"', JS[JS.index("const APP_VIEWS"):
                                      JS.index("const APP_VIEWS") + 140])
        self.assertIn('main[data-view="darkweb"] .content>'
                      ':not(#section-darkweb){display:none}', CSS)
        # showView closes menus first (existing behaviour preserved)
        show = JS[JS.index("function showView"):JS.index("function showView") + 500]
        self.assertIn("closeAllMenus()", show)

    def test_ready_queries_all_kinds(self):
        cases = [
            ("demo@example.com", "email", '"demo@example.com"'),
            ("demo-investigator", "username", '"demo-investigator"'),
            ("example.com", "domain", '"example.com"'),
            ("+30 6971234567", "phone", '"697 123 4567"'),
            ("0x0000000000000000000000000000000000000000", "wallet",
             '"0x0000000000000000000000000000000000000000"'),
            ("Γιώργος Παπαδόπουλος", "person", '"Παπαδοπουλος Γιωργος"'),
        ]
        for target, type_, expected in cases:
            self.assertIn(expected, darkweb.ready_queries(target, type_))
        onion = darkweb.make_onion_v3(bytes(range(32)))
        self.assertEqual(darkweb.ready_queries(onion, "onion"),
                         [f'"{onion}"'])

    def test_timeline_metadata_only(self):
        rows = darkweb.mention_timeline(
            {"dates": ["2026-01-02"],
             "stealers": [{"date": "2026-02-03", "family": "DemoStealer",
                           "os": "Windows"}]},
            "2026-12-24 10:00 UTC", "en")
        self.assertTrue(rows)
        for row in rows:
            self.assertTrue(row["date"])
            self.assertTrue(row["source"])
            self.assertIn(row["confidence"], ("possible", "unknown"))
            self.assertIn("not a confirmed finding", row["caveat"])
        self.assertEqual(rows[-1]["confidence"], "unknown")

    def test_manual_links_have_source_confidence_caveat(self):
        links = darkweb.manual_links("example.com", "domain", "en")
        self.assertEqual({link["source"] for link in links},
                         {"Ahmia", "Intelligence X", "Ransomware.live"})
        for link in links:
            self.assertEqual(link["confidence"], "unknown")
            self.assertIn("not a confirmed finding", link["caveat"])
            self.assertNotIn(".onion", link["url"].split("?")[0])

    def test_official_tor_links_only(self):
        urls = [link["url"] for link in darkweb.TOR_OFFICIAL_LINKS]
        self.assertEqual(urls, [
            "https://www.torproject.org/download",
            "https://support.torproject.org/tor-browser/",
            "https://support.torproject.org/tor-browser/security/",
        ])
        for url in urls:
            self.assertIn(url, HTML)
            self.assertIn(url, (ROOT / "app/guide.py").read_text(
                encoding="utf-8"))

    def test_tor_guide_el_en_hard_limits(self):
        for phrase in ("Ξεχωριστός υπολογιστής ή VM", "Safest",
                       "JavaScript κλειστό", "Κανένα πρόσθετο",
                       "χωρίς προσωπικούς", "SHA-256", "Νομική βάση",
                       "δεν συνδέεται στο Tor", "δεν ανοίγει .onion",
                       "Separate computer or VM", "JavaScript off",
                       "No extra add-ons", "no personal/agency accounts",
                       "Legal basis", "does not connect to Tor",
                       "open .onion"):
            self.assertIn(phrase, JS)
        section = HTML[HTML.index('id="section-darkweb"'):
                       HTML.index('id="section-capture"')]
        self.assertNotIn('type="password"', section)
        self.assertNotIn(".onion/", section.replace(
            "email / username / domain / τηλέφωνο / wallet / όνομα / .onion",
            ""))

    def test_investigation_section_timeline_queries_tor_links(self):
        async def fake_hudson(client, target, type_):
            return {"total": 1, "employees": None, "users": None,
                    "third_parties": None, "families": [],
                    "dates": ["2026-01-02"], "urls": [], "stealers": []}
        with mock.patch.object(darkweb, "hudsonrock_lookup", fake_hudson):
            result = asyncio.run(lookups.investigate(
                "demo@example.com", "email", lang="en"))
        section = [s for s in result["sections"]
                   if s.get("kind") == "darkweb"][0]
        self.assertIn('"demo@example.com"', section["ready_queries"])
        self.assertTrue(section["timeline"])
        self.assertEqual(len(section["tor_links"]), 3)
        self.assertIn("does NOT connect via Tor", section["warning"])
        blob = str(section)
        self.assertNotIn("password", blob.lower().replace(
            "does not download files/credentials", ""))

    def test_guide_darkweb_tor_el_en(self):
        for lang in ("el", "en"):
            view = guide.guide_view(lang)
            self.assertEqual(view["version"], "2.31.16")
            blob = str(view)
            self.assertIn("https://www.torproject.org/download", blob)
            self.assertIn("Safest", blob)
            self.assertIn("SHA-256", blob)
        self.assertIn("v2.26.0", str(guide.guide_view("el")))
        self.assertIn("v2.26.0", str(guide.guide_view("en")))

    def test_version_docs(self):
        self.assertEqual(VERSION, "2.31.16")
        self.assertIn("Version 2.31.16",
                      (ROOT / "README.md").read_text(encoding="utf-8"))
        self.assertIn("## 2.31.16",
                      (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"))
        self.assertIn("/static/styles.css?v=2.31.16", HTML)
        self.assertIn("/static/app.js?v=2.31.16", HTML)


if __name__ == "__main__":
    unittest.main()
