"""v2.18.0: safe dark-web mentions in a separate, clearly labelled section.

Mocks/fictional data only — no real target is sent anywhere, and no
.onion service is ever contacted.
"""
import asyncio
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="osint-test18-"))
os.environ.setdefault("AUTH_ENABLED", "true")
os.environ["MONITORING_SCHEDULER"] = "false"

from app import (auth, correlation, darkweb, db, entities, guide,  # noqa: E402
                 lookups, modules, reports)

ROOT = Path(__file__).resolve().parent.parent
ONION = darkweb.make_onion_v3(bytes(range(32)))


class Base(unittest.TestCase):
    def setUp(self):
        self._old = os.environ.get("DATA_DIR")
        self.tmp = tempfile.mkdtemp(prefix="osint-sprint18-")
        os.environ["DATA_DIR"] = self.tmp
        db.init_db()
        auth.create_user("admin18", "admin-password-123", "admin")
        darkweb._CACHE.clear()

    def tearDown(self):
        if self._old is None:
            os.environ.pop("DATA_DIR", None)
        else:
            os.environ["DATA_DIR"] = self._old


class OnionTests(Base):
    def test_v3_valid_and_detect(self):
        self.assertEqual(len(ONION), 62)  # 56 + ".onion"
        v = darkweb.validate_onion_v3(ONION)
        self.assertTrue(v["valid"], v)
        self.assertEqual(v["version"], 3)
        self.assertEqual(lookups.detect_type(ONION), "onion")
        self.assertEqual(lookups.detect_type(f"https://{ONION}/path"),
                         "onion")
        self.assertEqual(lookups.detect_type(f"www.{ONION}"), "onion")

    def test_v3_checksum_tamper_and_v2(self):
        bad = ("a" if ONION[0] != "a" else "b") + ONION[1:]
        self.assertFalse(darkweb.validate_onion_v3(bad)["valid"])
        v2 = darkweb.validate_onion_v3("abcdefghijklmnop.onion")
        self.assertTrue(v2["legacy_v2"])
        self.assertFalse(v2["valid"])
        self.assertFalse(darkweb.validate_onion_v3("example.com")["valid"])

    def test_onion_lookup_offline(self):
        result = asyncio.run(lookups.investigate(ONION, lang="el"))
        self.assertEqual(result["type"], "onion")
        titles = [s["title"] for s in result["sections"]]
        self.assertIn(darkweb.SECTION_TITLE_EL, titles)
        section = [s for s in result["sections"]
                   if s.get("kind") == "darkweb"][0]
        self.assertIn("ΔΕΝ ανοίγει .onion", section["warning"])
        blob = str(result)
        self.assertNotIn("hudsonrock.com/api", blob)


class ParserTests(Base):
    def test_hudsonrock_whitelist_discards_credentials(self):
        parsed = darkweb.parse_hudsonrock({
            "total": 3, "employees": 1, "users": 2, "third_parties": 0,
            "password": "hunter2-secret", "credentials": [
                {"username": "victim@example.com", "password": "p@ss"}],
            "data": {
                "stealer_families": [{"name": "Lumma", "occurrence": 2}],
                "dates_compromised": [{"date": "2026-01-02"}],
                "employees_urls": [
                    {"url": "https://vpn.example.com/login?token=abc",
                     "occurrence": 1, "type": "employee"}],
                "clients_urls": []},
            "stealers": [{
                "date_compromised": "2026-01-02T10:00:00",
                "stealer_family": "RedLine", "operating_system": "Windows 11",
                "computer_name": "DESKTOP-SECRET", "ip": "203.0.113.9",
                "malware_path": "C:/secret", "password": "hunter2-secret",
                "total_user_services": 12,
                "total_corporate_services": 3}]}, "domain")
        blob = str(parsed)
        for secret in ("hunter2", "victim@example.com", "DESKTOP-SECRET",
                       "203.0.113.9", "token=abc", "/login"):
            self.assertNotIn(secret, blob)
        self.assertEqual(parsed["total"], 3)
        self.assertEqual(parsed["urls"], ["vpn.example.com"])
        items = darkweb.hudsonrock_items(parsed)
        self.assertEqual(items[0]["status"], "possible")
        self.assertIn("Μεταδεδομένα μόνο", items[0]["value"])

    def test_hudsonrock_zero_and_unknown(self):
        zero = darkweb.hudsonrock_items(darkweb.parse_hudsonrock(
            {"total": 0}, "email"))
        self.assertEqual(zero[0]["status"], "not-found")
        self.assertIn("δεν αποδεικνύει", zero[0]["value"])
        unknown = darkweb.hudsonrock_items(darkweb.parse_hudsonrock(
            {"unexpected": True}, "email"))
        self.assertEqual(unknown[0]["status"], "unknown")

    def test_manual_links_terms(self):
        links = darkweb.manual_links("example.com", "domain", "el")
        urls = [l["url"] for l in links]
        self.assertTrue(any(u.startswith("https://ahmia.fi/search/?q=")
                            for u in urls))
        self.assertTrue(any(u.startswith("https://intelx.io/?s=")
                            for u in urls))
        self.assertTrue(any("ransomware.live" in u for u in urls))
        self.assertFalse(any(".onion" in u.split("?")[0] for u in urls))
        # IntelX: strong selectors only — no username link.
        user_links = darkweb.manual_links("someuser", "username", "en")
        self.assertFalse(any("intelx" in l["url"] for l in user_links))


class SectionTests(Base):
    def _investigate_email(self, side_effect=None, parsed=None):
        async def fake(client, target, type_):
            if side_effect:
                raise side_effect
            return parsed
        with mock.patch.object(darkweb, "hudsonrock_lookup", fake):
            return asyncio.run(lookups.investigate(
                "demo@example.com", type_="email", lang="el",
                profile="passive"))

    def test_darkweb_section_separate_passive(self):
        parsed = darkweb.parse_hudsonrock({"total": 1, "users": 1}, "email")
        result = self._investigate_email(parsed=parsed)
        dark = [s for s in result["sections"] if s.get("kind") == "darkweb"]
        self.assertEqual(len(dark), 1)
        self.assertEqual(dark[0]["title"], darkweb.SECTION_TITLE_EL)
        self.assertIn("αναφορές μόνο", dark[0]["warning"])
        self.assertTrue(dark[0]["checked_at"].endswith("UTC"))
        statuses = [i["status"] for i in dark[0]["items"]]
        self.assertIn("possible", statuses)
        # Passive profile still runs it (clearnet third party) and the
        # scan metadata records both dark-web modules as used.
        used = [m["id"] for m in result["scan"]["modules_used"]]
        self.assertIn("hudsonrock_infostealer", used)
        self.assertIn("darkweb_mentions", used)

    def test_darkweb_failure_is_unknown(self):
        result = self._investigate_email(
            side_effect=RuntimeError("boom"))
        dark = [s for s in result["sections"]
                if s.get("kind") == "darkweb"][0]
        self.assertTrue(any(i["status"] == "unknown"
                            and "Hudson Rock" in i["label"]
                            for i in dark["items"]))
        self.assertTrue(any("Hudson Rock" in c
                            for c in result["caveats"]))

    def test_darkweb_modules_admin_off(self):
        modules.set_module_enabled("hudsonrock_infostealer", False,
                                   "admin18")
        modules.set_module_enabled("darkweb_mentions", False, "admin18")
        result = self._investigate_email(
            parsed=darkweb.parse_hudsonrock({"total": 5}, "email"))
        self.assertFalse([s for s in result["sections"]
                          if s.get("kind") == "darkweb"])
        skipped = {m["id"]: m["reason"]
                   for m in result["scan"]["modules_skipped"]}
        self.assertEqual(skipped.get("hudsonrock_infostealer"), "disabled")
        self.assertEqual(skipped.get("darkweb_mentions"), "disabled")

    def test_english_section(self):
        async def fake(client, target, type_):
            return darkweb.parse_hudsonrock({"total": 0}, "domain")
        with mock.patch.object(darkweb, "hudsonrock_lookup", fake):
            result = asyncio.run(lookups.investigate(
                "example.com", type_="domain", lang="en"))
        dark = [s for s in result["sections"]
                if s.get("kind") == "darkweb"][0]
        self.assertEqual(dark["title"], darkweb.SECTION_TITLE_EN)
        self.assertIn("does NOT open .onion", dark["warning"])


class IntegrationTests(Base):
    def test_modules_registry(self):
        self.assertEqual(len(modules.MODULES), 44)
        self.assertIn("darkweb", modules.CATEGORIES)
        for mid in ("darkweb_mentions", "hudsonrock_infostealer"):
            self.assertEqual(modules.MODULE_BY_ID[mid]["category"],
                             "darkweb")
            self.assertEqual(modules.MODULE_BY_ID[mid]["mode"], "passive")
        self.assertIn("onion", modules.ALL_TYPES)
        self.assertIn("onion", lookups.TYPES)

    def test_correlation_onion_probable_only(self):
        self.assertIn("onion", correlation.PROBABLE_TYPES)
        self.assertNotIn("onion", correlation.EXACT_TYPES)

    def test_entities_extract_valid_onion_only(self):
        found = entities.extract_entities(
            f"mirror {ONION} and fake {'a' * 56}.onion here")
        onions = [e["value"] for e in found if e["type"] == "onion"]
        self.assertEqual(onions, [ONION])

    def test_redaction_masks_onion(self):
        masked = reports.mask_identifiers(f"see {ONION} now")
        self.assertNotIn(ONION, masked)
        self.assertIn("…onion", masked)

    def test_dossier_darkweb_warning_and_redaction(self):
        result = asyncio.run(lookups.investigate(ONION, lang="el"))
        inv = {"id": 1, "type": "onion", "target": ONION,
               "created_at": "2026-12-22 10:00:00", "created_by": "admin18",
               "confidence": "πιθανό", "sha256": "a" * 64,
               "result": result, "sources": result["sources"]}
        case = {"id": 1, "title": "DEMO", "reference": "", "status": "ανοικτή",
                "created_at": "2026-12-22", "created_by": "admin18",
                "legal_basis": "DEMO", "description": ""}
        html = reports.dossier_html(case, [inv], [], [], lang="el")
        self.assertIn("Dark Web — αναφορές μόνο", html)
        self.assertIn("ΔΕΝ ανοίγει .onion", html)
        redacted = reports.dossier_html(case, [inv], [], [], lang="el",
                                        redacted=True)
        self.assertNotIn(ONION, redacted)

    def test_guide_parity_and_section(self):
        el = guide.guide_view("el")
        en = guide.guide_view("en")
        self.assertEqual(el["version"], "2.31.22")
        ids_el = [s["id"] for s in el["sections"]]
        ids_en = [s["id"] for s in en["sections"]]
        self.assertEqual(ids_el, ids_en)
        self.assertIn("darkweb", ids_el)
        for view in (el, en):
            sec = [s for s in view["sections"] if s["id"] == "darkweb"][0]
            blob = str(sec)
            self.assertIn(".onion", blob)
            self.assertIn("Hudson Rock", blob)

    def test_docs_version(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("Version 2.31.22", readme)
        self.assertIn("Dark Web — mentions only", readme)
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertIn("## 2.18.0", changelog)
        wf = (ROOT / ".github/workflows/build-local.yml").read_text(
            encoding="utf-8")
        self.assertIn("tools/release_tools.py preflight", wf)  # BUILD-004 shared naming


if __name__ == "__main__":
    unittest.main()
