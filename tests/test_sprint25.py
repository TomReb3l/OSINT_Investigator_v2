"""v2.26.0: Zerion + Alchemy + Etherscan crypto bonus keys.

Mocks only — no real API key and no real wallet is ever sent to a
provider in tests (zero address for key tests).
"""
import asyncio
import base64
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="osint-test25-"))
os.environ.setdefault("AUTH_ENABLED", "true")
os.environ["MONITORING_SCHEDULER"] = "false"

from app import (api_usage, auth, capability, db, guide, i18n,  # noqa: E402
                 keyed_sources, lookups, modules)
from app.paths import VERSION  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
ADDR = "0x1111111111111111111111111111111111111111"
ZERO = keyed_sources.ZERO_ADDRESS


class Base(unittest.TestCase):
    def setUp(self):
        self._old = os.environ.get("DATA_DIR")
        self.tmp = tempfile.mkdtemp(prefix="osint-sprint25-")
        os.environ["DATA_DIR"] = self.tmp
        for env in ("ZERION_API_KEY", "ALCHEMY_API_KEY",
                    "ETHERSCAN_API_KEY"):
            os.environ.pop(env, None)
        db.init_db()
        auth.create_user("admin25", "admin-password-123", "admin")
        modules.begin_scan("full", "wallet")

    def tearDown(self):
        if self._old is None:
            os.environ.pop("DATA_DIR", None)
        else:
            os.environ["DATA_DIR"] = self._old


ZERION_DATA = {"data": [
    {"attributes": {"fungible_info": {"name": "Ether", "symbol": "ETH",
                                      "icon": {"url": "https://x/y.png"}},
                    "quantity": {"float": 1.5}, "price": 3000.0,
                    "value": 4500.0, "position_type": "wallet",
                    "flags": {}},
     "relationships": {"chain": {"data": {"id": "ethereum"}}}},
    {"attributes": {"fungible_info": {"name": "USD Coin", "symbol": "USDC"},
                    "quantity": {"float": 200.0}, "price": 1.0,
                    "value": 200.0, "position_type": "deposit",
                    "flags": {}},
     "relationships": {"chain": {"data": {"id": "base"}}}},
    {"attributes": {"fungible_info": {"name": "Free Money", "symbol": "FREE"},
                    "quantity": {"float": 999999.0}, "price": 1.0,
                    "value": 999999.0, "position_type": "wallet",
                    "flags": {"is_trash": True}},
     "relationships": {"chain": {"data": {"id": "ethereum"}}}},
]}

ALCHEMY_DATA = {"data": {"tokens": [
    {"network": "eth-mainnet", "address": ADDR, "tokenAddress": None,
     "tokenBalance": "0x14d1120d7b160000",
     "tokenMetadata": {"symbol": "ETH", "name": "Ether", "decimals": 18},
     "tokenPrices": [{"currency": "usd", "value": "3000.00",
                      "lastUpdatedAt": "2026-12-24T10:00:00Z"}]},
    {"network": "base-mainnet", "address": ADDR,
     "tokenAddress": "0x2222222222222222222222222222222222222222",
     "tokenBalance": "0x0",
     "tokenMetadata": {"symbol": "ZERO", "name": "Zero", "decimals": 18},
     "tokenPrices": []},
    {"network": "polygon-mainnet", "address": ADDR,
     "tokenAddress": "0x3333333333333333333333333333333333333333",
     "tokenBalance": "0xde0b6b3a7640000",
     "tokenMetadata": {"symbol": None, "name": None, "decimals": 18},
     "tokenPrices": []},
]}, "error": {"partialErrors": [{"network": "arb-mainnet",
                                 "message": "boom"}]}}

ETHERSCAN_DATA = {"status": "1", "message": "OK", "result": [
    {"timeStamp": "1766560800", "hash": "0xabcdefabcdefabcdefabcdef",
     "from": ADDR, "to": "0x2222222222222222222222222222222222222222",
     "value": "1000000000000000000", "isError": "0"},
    {"timeStamp": "1766474400", "hash": "0x123456123456123456123456",
     "from": "0x4444444444444444444444444444444444444444", "to": ADDR,
     "value": "500000000000000000", "isError": "1"},
]}


class ParserTests(Base):
    def test_zerion_parser_total_excludes_spam(self):
        items = keyed_sources.parse_zerion_positions(
            ZERION_DATA, "2026-12-24 10:00")
        blob = " ".join(i["label"] + " " + i["value"] for i in items)
        self.assertIn("$4,700.00", blob)          # 4500 + 200, spam out
        self.assertNotIn("999,999", blob)
        self.assertIn("spam/trash", blob)
        self.assertIn("FREE", blob)
        self.assertIn("wallet ≠ ταυτότητα", blob)
        self.assertIn("2026-12-24 10:00 UTC", blob)
        self.assertNotIn("x/y.png", blob)          # icon URL discarded

    def test_zerion_empty(self):
        items = keyed_sources.parse_zerion_positions({"data": []})
        self.assertIn("Δεν αναφέρθηκαν", items[0]["value"])

    def test_alchemy_parser_partial_and_unverified(self):
        items = keyed_sources.parse_alchemy_tokens(
            ALCHEMY_DATA, "2026-12-24 10:00")
        blob = " ".join(i["label"] + " " + i["value"] for i in items)
        self.assertIn("$4,500.00", blob)
        self.assertIn("1/2 tokens με τιμή USD", blob)  # zero-balance dropped
        self.assertNotIn("ZERO", blob)
        self.assertIn("πιθανό spam/μη επαληθευμένο", blob)
        partial = [i for i in items if i.get("status") == "unknown"]
        self.assertEqual(len(partial), 1)
        self.assertIn("Arbitrum", partial[0]["value"])
        self.assertIn("ελλιπές", partial[0]["value"])

    def test_etherscan_parser_direction_and_failure(self):
        items = keyed_sources.parse_etherscan_txlist(ETHERSCAN_DATA, ADDR)
        blob = items[0]["value"]
        self.assertIn("εξερχόμενη 1 ETH", blob)
        self.assertIn("εισερχόμενη 0.5 ETH", blob)
        self.assertIn("αποτυχημένη", blob)
        self.assertIn("wallet ≠ ταυτότητα", blob)

    def test_etherscan_error_bodies_are_unknown(self):
        rate = keyed_sources.parse_etherscan_txlist(
            {"status": "0", "message": "NOTOK",
             "result": "Max rate limit reached"}, ADDR)
        self.assertEqual(rate[0]["status"], "unknown")
        self.assertIn("429", rate[0]["value"])
        bad_key = keyed_sources.parse_etherscan_txlist(
            {"status": "0", "message": "NOTOK",
             "result": "Invalid API Key"}, ADDR)
        self.assertEqual(bad_key[0]["status"], "unknown")
        self.assertIn("απορρίφθηκε", bad_key[0]["value"])
        none = keyed_sources.parse_etherscan_txlist(
            {"status": "0", "message": "No transactions found",
             "result": []}, ADDR)
        self.assertIn("Δεν αναφέρθηκαν", none[0]["value"])
        self.assertNotEqual(none[0].get("status"), "unknown")


class LookupTests(Base):
    def test_silent_without_key(self):
        for factory in (keyed_sources.zerion_wallet_items,
                        keyed_sources.alchemy_wallet_items,
                        keyed_sources.etherscan_wallet_items):
            self.assertEqual(asyncio.run(factory(ADDR)), [])

        async def no_network(*a, **k):
            raise AssertionError("bonus source called without key")

        with mock.patch.object(keyed_sources, "_request", no_network), \
                mock.patch.object(lookups.deep, "wallet_tx_items",
                                  lambda *a, **k: _empty_tx()):
            result = asyncio.run(lookups.lookup_wallet(ADDR))
        titles = [s["title"] for s in result["sections"]]
        self.assertNotIn("Crypto bonus πηγές (με API key)", titles)
        self.assertFalse(any("bonus" in s for s in result["sources"]))

    def test_lookup_with_keys_one_call_each(self):
        modules.set_api_key("zerion", "zerion-secret-1111", "admin25")
        modules.set_api_key("alchemy", "alchemy-secret-2222", "admin25")
        modules.set_api_key("etherscan", "etherscan-secret-3333", "admin25")
        modules.begin_scan("passive", "wallet")  # passive: still runs
        calls = []

        async def fake_request(method, url, provider, module_id, **kw):
            calls.append(provider)
            if provider == "Zerion":
                self.assertIn(ADDR, url)
                expect = "Basic " + base64.b64encode(
                    b"zerion-secret-1111:").decode()
                self.assertEqual(kw["headers"]["Authorization"], expect)
                self.assertEqual(kw["params"]["filter[trash]"], "no_filter")
                return ZERION_DATA, None
            if provider == "Alchemy":
                self.assertEqual(method, "POST")
                body = kw["json"]
                self.assertEqual(body["addresses"][0]["address"], ADDR)
                self.assertEqual(len(body["addresses"][0]["networks"]), 5)
                return ALCHEMY_DATA, None
            self.assertEqual(provider, "Etherscan")
            self.assertEqual(kw["params"]["chainid"], 1)
            self.assertEqual(kw["params"]["action"], "txlist")
            self.assertEqual(kw["params"]["apikey"],
                             "etherscan-secret-3333")
            return ETHERSCAN_DATA, None

        with mock.patch.object(keyed_sources, "_request", fake_request), \
                mock.patch.object(lookups.deep, "wallet_tx_items",
                                  lambda *a, **k: _empty_tx()):
            result = asyncio.run(lookups.lookup_wallet(ADDR))
        self.assertEqual(sorted(calls),
                         ["Alchemy", "Etherscan", "Zerion"])  # one each
        blob = str(result)
        for secret in ("zerion-secret", "alchemy-secret",
                       "etherscan-secret"):
            self.assertNotIn(secret, blob)
        titles = [s["title"] for s in result["sections"]]
        self.assertIn("Crypto bonus πηγές (με API key)", titles)
        self.assertIn("Zerion — σύνολο portfolio (USD)", blob)
        self.assertIn("Alchemy — σύνολο tokens (USD)", blob)
        self.assertIn("Etherscan — πρόσφατες συναλλαγές Ethereum", blob)
        self.assertTrue(any("στάλθηκε στον πάροχο" in c
                            for c in result["caveats"]))
        for source in ("Zerion API (bonus key)", "Alchemy API (bonus key)",
                       "Etherscan API V2 (bonus key)"):
            self.assertIn(source, result["sources"])
        # EN translation of labels/section
        en = i18n.translate_result(result, "en")
        en_blob = str(en)
        self.assertIn("Crypto bonus sources (API key)", en_blob)
        self.assertIn("Zerion — portfolio total (USD)", en_blob)
        self.assertIn("wallet ≠ identity", en_blob)

    def test_provider_error_is_unknown_not_blank(self):
        modules.set_api_key("zerion", "zerion-secret-1111", "admin25")

        async def fake_429(method, url, provider, module_id, **kw):
            return None, keyed_sources._unknown(provider, 429)

        with mock.patch.object(keyed_sources, "_request", fake_429):
            items = asyncio.run(keyed_sources.zerion_wallet_items(ADDR))
        self.assertEqual(items[0]["status"], "unknown")
        self.assertIn("δεν είναι «δεν βρέθηκε»", items[0]["value"])


async def _empty_tx():
    return [], []


class KeyTestAndMeterTests(Base):
    def _mock_client(self, handler):
        class Resp:
            def __init__(self, status, body):
                self.status_code = status
                self.headers = {}
                self.content = b"{}"
                self._body = body

            def json(self):
                return self._body

        class Client:
            def __init__(self, *a, **k):
                pass

            async def __aenter__(self):
                return self

            async def __aexit__(self, *a):
                return False

            async def request(self, method, url, **kw):
                return handler(method, url, kw, Resp)

        return Client

    def test_key_tests_zero_address_and_official_meter(self):
        seen = []

        def handler(method, url, kw, Resp):
            seen.append((method, url, kw))
            if "zerion" in url:
                self.assertTrue(url.endswith("/v1/chains/ethereum"), url)
                return Resp(200, {"data": {"id": "ethereum"}})
            if "alchemy" in url:
                self.assertEqual(
                    kw["json"]["addresses"][0]["address"], ZERO)
                return Resp(200, {"data": {"tokens": []}})
            self.assertEqual(kw["params"]["action"], "getapilimit")
            self.assertEqual(kw["params"]["chainid"], 1)
            return Resp(200, {"status": "1", "result": {
                "creditsUsed": 10, "creditsAvailable": 99990,
                "creditLimit": 100000, "limitInterval": "1 day"}})

        orig = keyed_sources.httpx.AsyncClient
        keyed_sources.httpx.AsyncClient = self._mock_client(handler)
        try:
            for provider in ("zerion", "alchemy", "etherscan"):
                out = asyncio.run(keyed_sources.test_provider_key(
                    provider, f"{provider}-secret-9999"))
                self.assertTrue(out["ok"], out)
                self.assertNotIn("secret", str(out))
        finally:
            keyed_sources.httpx.AsyncClient = orig
        self.assertEqual(len(seen), 3)
        st = api_usage.status("etherscan")
        self.assertEqual(st["official"]["remaining"], 99990)
        self.assertEqual(st["official"]["source"], "getapilimit")

    def test_key_test_invalid_etherscan_body(self):
        def handler(method, url, kw, Resp):
            return Resp(200, {"status": "0", "message": "NOTOK",
                              "result": "Invalid API Key"})

        orig = keyed_sources.httpx.AsyncClient
        keyed_sources.httpx.AsyncClient = self._mock_client(handler)
        try:
            out = asyncio.run(keyed_sources.test_provider_key(
                "etherscan", "bad-secret-0000"))
        finally:
            keyed_sources.httpx.AsyncClient = orig
        self.assertFalse(out["ok"])
        self.assertEqual(out["status"], "invalid")
        self.assertNotIn("bad-secret", str(out))

    def test_meter_limits(self):
        self.assertEqual(api_usage.DEFAULT_LIMITS["zerion"],
                         [(2000, "day")])
        self.assertEqual(api_usage.DEFAULT_LIMITS["alchemy"], [])
        self.assertEqual(api_usage.DEFAULT_LIMITS["etherscan"],
                         [(100000, "day")])
        api_usage.record("zerion", 200)
        st = api_usage.status("zerion")
        self.assertEqual(st["windows"][0]["limit"], 2000)
        self.assertEqual(st["windows"][0]["remaining_estimate"], 1999)
        self.assertEqual(st["headline"]["kind"], "estimate")


class RegistryTests(Base):
    def test_modules_providers_capability(self):
        self.assertEqual(len(modules.MODULES), 44)
        for provider in ("zerion", "alchemy", "etherscan"):
            meta = modules.PROVIDERS[provider]
            self.assertEqual(meta["tier"], "free_limits")
            self.assertEqual(meta["checked"], "2026-12-24")
            st = next(s for s in modules.all_key_status()
                      if s["provider"] == provider)
            self.assertFalse(st["configured"])
        for mid in ("zerion_wallet", "alchemy_wallet",
                    "etherscan_wallet"):
            mod = modules.MODULE_BY_ID[mid]
            self.assertEqual(mod["types"], ["wallet"])
            self.assertEqual(mod["category"], "crypto")
            self.assertEqual(mod["mode"], "passive")
            self.assertTrue(mod["silent_without_key"])
        full = capability.compute()
        self.assertEqual(full["max_without_paid"], 100)
        self.assertEqual(full["bonus_max"], 16)
        wiz = capability.wizard_steps()
        providers = [s.get("provider") for s in wiz["steps"]]
        for provider in ("zerion", "alchemy", "etherscan"):
            self.assertIn(provider, providers)
            self.assertGreater(providers.index(provider),
                               providers.index("pulsedive"))
        self.assertNotIn("hibp", providers)
        self.assertNotIn("securitytrails", providers)

    def test_key_masked_guide_docs_version(self):
        status = modules.set_api_key("zerion", "zerion-secret-7777",
                                     "admin25")
        self.assertEqual(status["masked"], "…7777")
        self.assertNotIn("zerion-secret", str(status))
        self.assertEqual(VERSION, "2.31.22")
        for lang in ("el", "en"):
            blob = str(guide.guide_view(lang))
            for name in ("Zerion", "Alchemy", "Etherscan", "44 modules",
                         "v2.26.0"):
                self.assertIn(name, blob)
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("Version 2.31.22", readme)
        self.assertIn("Zerion Wallet", readme)
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertIn("## 2.31.22", changelog)
        wf = (ROOT / ".github/workflows/build-local.yml").read_text(
            encoding="utf-8")
        self.assertIn("tools/release_tools.py preflight", wf)  # BUILD-004 shared naming
        self.assertIn("tools/release_tools.py smoke", wf)  # BUILD-002 strict smoke
        html = (ROOT / "static/index.html").read_text(encoding="utf-8")
        self.assertIn("/static/app.js?v=2.31.22", html)
        js = (ROOT / "static/app.js").read_text(encoding="utf-8")
        self.assertIn("zerion|alchemy|etherscan", js)


if __name__ == "__main__":
    unittest.main()
