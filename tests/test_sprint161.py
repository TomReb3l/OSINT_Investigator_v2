"""v2.16.1: free-first API sources, plan labels, OTX + Pulsedive."""
import asyncio
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="osint-test161-"))
os.environ.setdefault("AUTH_ENABLED", "true")
os.environ["MONITORING_SCHEDULER"] = "false"

from app import (auth, capability, db, guide, keyed_sources, lookups,  # noqa: E402
                 modules)

ROOT = Path(__file__).resolve().parent.parent


class Base(unittest.TestCase):
    def setUp(self):
        self._old = os.environ.get("DATA_DIR")
        self.tmp = tempfile.mkdtemp(prefix="osint-sprint161-")
        os.environ["DATA_DIR"] = self.tmp
        for env in ("VIRUSTOTAL_API_KEY", "ABUSEIPDB_API_KEY",
                    "URLSCAN_API_KEY", "SHODAN_API_KEY", "HIBP_API_KEY",
                    "SECURITYTRAILS_API_KEY", "OTX_API_KEY",
                    "PULSEDIVE_API_KEY"):
            os.environ.pop(env, None)
        db.init_db()
        auth.create_user("admin161", "admin-password-123", "admin")

    def tearDown(self):
        if self._old is None:
            os.environ.pop("DATA_DIR", None)
        else:
            os.environ["DATA_DIR"] = self._old


class PlanLabelTests(Base):
    def test_every_provider_labelled_with_limits_and_source(self):
        for provider, meta in modules.PROVIDERS.items():
            self.assertIn(meta["tier"], ("free", "free_limits", "paid"),
                          provider)
            self.assertTrue(meta["limits_el"] and meta["limits_en"], provider)
            self.assertTrue(meta["pricing_url"].startswith("https://"),
                            provider)
        self.assertEqual(modules.PLAN_CHECKED, "2026-12-20")
        for paid in ("hibp", "securitytrails"):
            self.assertEqual(modules.PROVIDERS[paid]["tier"], "paid")
            st = next(s for s in modules.all_key_status()
                      if s["provider"] == paid)
            self.assertEqual(st["tier_label_el"], "ΕΠΙ ΠΛΗΡΩΜΗ προαιρετικό")
            self.assertEqual(st["tier_label_en"], "PAID optional")
        for free in ("virustotal", "abuseipdb", "urlscan", "shodan",
                     "otx", "pulsedive"):
            self.assertEqual(modules.PROVIDERS[free]["tier"], "free_limits")

    def test_paid_not_in_wizard_or_next_steps(self):
        wiz = capability.wizard_steps()
        providers = [s.get("provider") for s in wiz["steps"]]
        self.assertNotIn("hibp", providers)
        self.assertNotIn("securitytrails", providers)
        self.assertIn("otx", providers)
        self.assertIn("pulsedive", providers)
        for step in wiz["steps"]:
            if step.get("provider"):
                self.assertFalse(step["paid"])
                self.assertTrue(step["tier_label_el"])
                self.assertIn(step["plan_checked"],
                              ("2026-12-20", "2026-12-22", "2026-12-23", "2026-12-24"))
        bonus = {i["provider"] for i in wiz["bonus_items"]}
        self.assertEqual(bonus, {"hibp", "securitytrails",
                                 "abstractapi", "ipqualityscore",
                                 "zerion", "alchemy", "etherscan"})
        nxt = {i.get("provider") for i in capability.compute()["next_steps"]}
        self.assertNotIn("hibp", nxt)
        self.assertNotIn("securitytrails", nxt)

    def test_score_100_free_weights(self):
        self.assertEqual(sum(w for _, w, *_ in capability.FREE_PROVIDERS), 30)
        self.assertEqual([p for p, *_ in capability.FREE_PROVIDERS],
                         ["virustotal", "abuseipdb", "urlscan", "shodan",
                          "otx", "pulsedive"])
        self.assertEqual(len(modules.MODULES), 44)

    def test_paid_sources_silent_without_key(self):
        async def boom():
            raise AssertionError("paid source must not run keyless")
        items = asyncio.run(lookups._run_paid_optional("hibp", "hibp", boom))
        self.assertEqual(items, [])
        modules.set_api_key("hibp", "paid-key-123456", "admin161")

        async def ok():
            return [{"label": "x", "value": "y"}]
        with mock.patch.object(modules, "allowed", return_value=True):
            items = asyncio.run(
                lookups._run_paid_optional("hibp", "hibp", ok))
        self.assertEqual(len(items), 1)


class OtxPulsediveTests(Base):
    def test_parsers(self):
        items = keyed_sources.parse_otx_general(
            {"pulse_info": {"count": 2, "pulses": [
                {"name": "P1", "adversary": "APT-X", "tags": ["apt"]}]},
             "asn": "AS123", "country_name": "Greece"})
        blob = str(items)
        # v2.31.15: pulse with no visible target link is not named
        self.assertNotIn("P1", blob)
        self.assertNotIn("APT-X", blob)
        self.assertIn("χωρίς ορατή σύνδεση", blob)
        rel = keyed_sources.parse_otx_general(
            {"pulse_info": {"count": 1, "pulses": [
                {"name": "example.com P1", "adversary": "APT-X",
                 "tags": ["apt"]}] }}, target="example.com")
        self.assertIn("example.com P1", str(rel))
        self.assertIn("APT-X", str(rel))
        pdns = keyed_sources.parse_otx_passive_dns(
            {"passive_dns": [{"hostname": "a.example.com",
                              "address": "1.2.3.4", "last": "2026-01-01"}]})
        self.assertIn("a.example.com", pdns[0]["value"])
        items = keyed_sources.parse_pulsedive(
            {"risk": "high", "riskfactors": ["known bad"],
             "threats": [{"name": "T1"}], "feeds": [{"name": "F1"}],
             "stamp_updated": "2026-01-01 00:00:00"})
        self.assertIn("high", str(items))
        self.assertIn("T1", str(items))
        self.assertIn("Δεν βρέθηκε",
                      keyed_sources.parse_pulsedive({"error": "x"})[0]["value"])

    def test_items_mocked_and_key_never_echoed(self):
        modules.set_api_key("otx", "otx-secret-key-7777", "admin161")
        modules.set_api_key("pulsedive", "pd-secret-key-8888", "admin161")
        calls = []

        async def fake_request(method, url, provider, module_id, **kw):
            calls.append((url, kw))
            if "passive_dns" in url:
                return {"passive_dns": []}, None
            if "otx" in url:
                return {"pulse_info": {"count": 0, "pulses": []}}, None
            return {"risk": "none"}, None

        with mock.patch.object(keyed_sources, "_request", fake_request):
            otx = asyncio.run(keyed_sources.otx_items("domain", "example.com"))
            pd = asyncio.run(keyed_sources.pulsedive_items("example.com"))
        self.assertTrue(otx and pd)
        self.assertNotIn("otx-secret-key-7777", str(otx))
        self.assertNotIn("pd-secret-key-8888", str(pd))
        # OTX key in header, Pulsedive key in params (documented auth).
        self.assertTrue(any(
            kw.get("headers", {}).get("X-OTX-API-KEY") == "otx-secret-key-7777"
            for _, kw in calls))
        self.assertTrue(any(
            kw.get("params", {}).get("key") == "pd-secret-key-8888"
            for _, kw in calls))

    def test_unknown_on_failure_not_not_found(self):
        modules.set_api_key("otx", "otx-key-123456", "admin161")

        async def fake_request(method, url, provider, module_id, **kw):
            return None, keyed_sources._unknown(provider, 429)

        with mock.patch.object(keyed_sources, "_request", fake_request):
            items = asyncio.run(keyed_sources.otx_items("ip", "1.2.3.4"))
        self.assertEqual(items[0]["status"], "unknown")
        self.assertIn("429", items[0]["value"])

    def test_key_test_endpoints_registered(self):
        # Unknown provider still honest; otx/pulsedive reach network layer
        # (mocked transport failure -> unreachable, never valid).
        import httpx

        class Boom:
            def __init__(self, *a, **kw):
                pass

            async def __aenter__(self):
                return self

            async def __aexit__(self, *a):
                return False

            async def request(self, *a, **kw):
                raise httpx.ConnectError("down")

        with mock.patch.object(keyed_sources.httpx, "AsyncClient", Boom):
            for provider in ("otx", "pulsedive"):
                r = asyncio.run(
                    keyed_sources.test_provider_key(provider, "key-123456"))
                self.assertEqual(r["status"], "unreachable", provider)
                self.assertNotIn("key-123456", str(r))


class DocsTests(Base):
    def test_guide_labels_both_languages(self):
        for lang, paid, free in (("el", "ΕΠΙ ΠΛΗΡΩΜΗ προαιρετικό",
                                  "Δωρεάν πλάνο με όρια"),
                                 ("en", "PAID optional",
                                  "Free plan with limits")):
            g = guide.guide_view(lang)
            self.assertEqual(g["version"], "2.31.23")
            blob = str(g)
            self.assertIn(paid, blob)
            self.assertIn(free, blob)
            self.assertIn("AlienVault OTX", blob)
            self.assertIn("Pulsedive", blob)
            self.assertIn("2026-12-20", blob)
            self.assertIn("v2.17.0", blob)

    def test_readme_and_workflow(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("Version 2.31.23", readme)
        self.assertIn("Paid optional", readme)
        self.assertIn("AlienVault OTX", readme)
        wf = (ROOT / ".github/workflows/build-local.yml").read_text(
            encoding="utf-8")
        self.assertIn("tools/release_tools.py preflight", wf)  # BUILD-004 shared naming
        self.assertIn("tools/release_tools.py smoke", wf)  # BUILD-002 strict smoke


if __name__ == "__main__":
    unittest.main()
