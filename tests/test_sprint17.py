"""v2.17.0: AbstractAPI + IPQualityScore phone validation (free bonus).

Mocks only — no real number is ever sent to a provider in tests.
"""
import asyncio
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="osint-test17-"))
os.environ.setdefault("AUTH_ENABLED", "true")
os.environ["MONITORING_SCHEDULER"] = "false"

from app import (auth, capability, db, guide, keyed_sources, lookups,  # noqa: E402
                 modules)

ROOT = Path(__file__).resolve().parent.parent
FAKE_GR = "+306971234567"  # documentation-style example number


class Base(unittest.TestCase):
    def setUp(self):
        self._old = os.environ.get("DATA_DIR")
        self.tmp = tempfile.mkdtemp(prefix="osint-sprint17-")
        os.environ["DATA_DIR"] = self.tmp
        for env in ("ABSTRACTAPI_PHONE_API_KEY", "IPQUALITYSCORE_API_KEY"):
            os.environ.pop(env, None)
        db.init_db()
        auth.create_user("admin17", "admin-password-123", "admin")
        modules.begin_scan("full", "phone")

    def tearDown(self):
        if self._old is None:
            os.environ.pop("DATA_DIR", None)
        else:
            os.environ["DATA_DIR"] = self._old


class ParserTests(Base):
    def test_abstractapi_parser_reported_carrier(self):
        items = keyed_sources.parse_abstractapi_phone({
            "phone": "306971234567", "valid": True,
            "format": {"international": FAKE_GR, "local": "6971234567"},
            "country": {"code": "GR", "name": "Greece", "prefix": "+30"},
            "location": "Athens", "type": "Mobile", "carrier": "Vodafone"})
        blob = " ".join(i["label"] + i["value"] for i in items)
        self.assertIn("πάροχος (όπως αναφέρεται)", blob)
        self.assertIn("όχι εγγύηση τρέχοντος", blob)
        self.assertEqual(keyed_sources.reported_carrier(items), "Vodafone")

    def test_ipqs_parser_discards_owner_and_emails(self):
        items = keyed_sources.parse_ipqs_phone({
            "success": True, "valid": True, "fraud_score": 85,
            "recent_abuse": True, "VOIP": True, "prepaid": False,
            "risky": True, "active": True, "name": "Secret Owner Name",
            "carrier": "Cosmote", "line_type": "Wireless", "country": "GR",
            "region": "Attica", "city": "Athens", "leaked": False,
            "spammer": False,
            "associated_email_addresses": {"emails": ["owner@example.com"]}})
        blob = " ".join(i["label"] + i["value"] for i in items)
        self.assertNotIn("Secret Owner", blob)
        self.assertNotIn("owner@example.com", blob)
        self.assertIn("85/100", blob)
        self.assertIn("VoIP", blob)
        self.assertEqual(keyed_sources.reported_carrier(items), "Cosmote")

    def test_ipqs_quota_and_invalid(self):
        quota = keyed_sources.parse_ipqs_phone({
            "success": False,
            "message": "You have insufficient credits to make this query."})
        self.assertEqual(quota[0]["status"], "unknown")
        self.assertIn("credits", quota[0]["value"])
        invalid = keyed_sources.parse_ipqs_phone({
            "success": False, "valid": False, "carrier": "N/A",
            "message": "Invalid/nonexistent phone number."})
        self.assertIn("Μη έγκυρος", invalid[0]["value"])


class IntegrationTests(Base):
    def test_silent_without_key(self):
        self.assertEqual(asyncio.run(
            keyed_sources.abstractapi_phone_items(FAKE_GR, "GR")), [])
        self.assertEqual(asyncio.run(
            keyed_sources.ipqs_phone_items(FAKE_GR, "GR")), [])
        result = asyncio.run(lookups.lookup_phone(FAKE_GR))
        titles = [s["title"] for s in result["sections"]]
        self.assertFalse(any("AbstractAPI" in t or "IPQualityScore" in t
                             for t in titles))
        self.assertFalse(any("τρίτο πάροχο" in c
                             for c in result["caveats"]))
        skipped = {m["id"] for m in
                   modules.current().summary()["modules_skipped"]}
        self.assertNotIn("abstractapi_phone", skipped)
        self.assertNotIn("ipqs_phone", skipped)

    def test_lookup_with_keys_mismatch_possible_porting(self):
        modules.set_api_key("abstractapi", "abs-secret-key-1111", "admin17")
        modules.set_api_key("ipqualityscore", "ipqs-secret-key-2222",
                            "admin17")
        modules.begin_scan("passive", "phone")  # passive: still runs

        async def fake_request(method, url, provider, module_id, **kw):
            if provider == "AbstractAPI":
                # Default product = Phone Intelligence (main).
                self.assertEqual(
                    url, "https://phoneintelligence.abstractapi.com/v1/")
                self.assertEqual(kw["params"]["phone"], "306971234567")
                self.assertIn("phone_carrier", kw["params"]["fields"])
                self.assertNotIn("phone_registration",
                                 kw["params"]["fields"])
                self.assertTrue(kw["headers"]["Authorization"]
                                .startswith("Bearer "))
                self.assertNotIn("abs-secret", url)
                return {"phone_validation": {"is_valid": True,
                                             "line_status": "active",
                                             "is_voip": False},
                        "phone_carrier": {"name": "Vodafone Greece",
                                          "line_type": "mobile"},
                        "phone_location": {"country_name": "Greece",
                                           "country_code": "GR"},
                        "phone_registration": {"name": "Must Not Appear"}}, None
            self.assertEqual(kw["headers"]["IPQS-KEY"],
                             "ipqs-secret-key-2222")
            self.assertNotIn("ipqs-secret", url)
            return {"success": True, "valid": True, "fraud_score": 10,
                    "VOIP": False, "prepaid": True, "carrier": "Vodafone",
                    "line_type": "Wireless", "country": "GR",
                    "name": "Must Not Appear"}, None

        with mock.patch.object(keyed_sources, "_request", fake_request):
            result = asyncio.run(lookups.lookup_phone(FAKE_GR))
        blob = str(result)
        self.assertNotIn("Must Not Appear", blob)
        self.assertNotIn("abs-secret", blob)
        self.assertNotIn("ipqs-secret", blob)
        # 697 prefix = Cosmote originally; reported Vodafone => porting hint
        self.assertIn("πιθανή φορητότητα", blob)
        self.assertIn("foritotita", blob)
        self.assertTrue(any("τρίτο πάροχο" in c
                            for c in result["caveats"]))
        self.assertIn("AbstractAPI Phone API", result["sources"])
        self.assertIn("IPQualityScore Phone Validation API",
                      result["sources"])

    def test_provider_error_is_unknown(self):
        modules.set_api_key("abstractapi", "abs-secret-key-1111", "admin17")
        modules.begin_scan("full", "phone")

        async def fake_429(method, url, provider, module_id, **kw):
            return None, keyed_sources._unknown(provider, 429)

        with mock.patch.object(keyed_sources, "_request", fake_429):
            items = asyncio.run(
                keyed_sources.abstractapi_phone_items(FAKE_GR, "GR"))
        self.assertEqual(items[0]["status"], "unknown")
        self.assertIn("429", items[0]["value"])
        quota = keyed_sources._unknown("AbstractAPI", 422)
        self.assertIn("credits", quota["value"])

    def test_modules_providers_capability(self):
        self.assertEqual(len(modules.MODULES), 44)
        for provider in ("abstractapi", "ipqualityscore"):
            meta = modules.PROVIDERS[provider]
            self.assertEqual(meta["tier"], "free_limits")
            expected = "2026-12-23" if provider == "abstractapi" \
                else "2026-12-22"
            self.assertEqual(meta["checked"], expected)
            st = next(s for s in modules.all_key_status()
                      if s["provider"] == provider)
            self.assertEqual(st["plan_checked"], expected)
            self.assertFalse(st["configured"])
        for mid in ("abstractapi_phone", "ipqs_phone"):
            mod = modules.MODULE_BY_ID[mid]
            self.assertEqual(mod["types"], ["phone"])
            self.assertEqual(mod["mode"], "passive")
        # 100% core unchanged; phone keys are bonus, in wizard last,
        # paid providers still never prompted.
        self.assertEqual(sum(w for _, w, *_ in capability.FREE_PROVIDERS), 30)
        full = capability.compute()
        self.assertEqual(full["max_without_paid"], 100)
        self.assertEqual(full["bonus_max"], 16)
        wiz = capability.wizard_steps()
        providers = [s.get("provider") for s in wiz["steps"]]
        self.assertIn("abstractapi", providers)
        self.assertIn("ipqualityscore", providers)
        self.assertNotIn("hibp", providers)
        self.assertNotIn("securitytrails", providers)
        self.assertGreater(providers.index("abstractapi"),
                           providers.index("pulsedive"))

    def test_key_masked_and_guide_docs(self):
        status = modules.set_api_key("ipqualityscore",
                                     "ipqs-secret-key-9999", "admin17")
        self.assertEqual(status["masked"], "…9999")
        self.assertNotIn("ipqs-secret", str(status))
        for lang in ("el", "en"):
            blob = str(guide.guide_view(lang))
            self.assertIn("AbstractAPI", blob)
            self.assertIn("IPQualityScore", blob)
            self.assertIn("40 modules", blob)
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("Version 2.31.24", readme)
        self.assertIn("AbstractAPI Phone", readme)
        self.assertIn("as reported by the source", readme)
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertIn("## 2.17.0", changelog)
        wf = (ROOT / ".github/workflows/build-local.yml").read_text(
            encoding="utf-8")
        self.assertIn("tools/release_tools.py preflight", wf)  # BUILD-004 shared naming


if __name__ == "__main__":
    unittest.main()
