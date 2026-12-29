"""Unit tests: Sprint 2 target types (url/wallet/iban), detect/normalize,
parsers with recorded-shape fixtures, and offline-honesty behaviour."""
import unittest
from unittest import mock

import httpx

from app import entities, lookups

BTC_LEGACY = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"
BTC_BECH32 = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
BTC_TAPROOT = "bc1p5d7rjq7g6rdk2yhzks9smlaqtedr4dekq08ge8ztwac72sfr9rusxg3297"
ETH_ADDR = "0xde0B295669a9FD93d5F28D9Ec85E40f4cb697BAe"
GR_IBAN = "GR1601101250000000012300695"


class DetectTypeTests(unittest.TestCase):
    def test_detect_new_types(self):
        self.assertEqual(lookups.detect_type("https://example.com/path?x=1"), "url")
        self.assertEqual(lookups.detect_type("example.com/path"), "url")
        self.assertEqual(lookups.detect_type(BTC_LEGACY), "wallet")
        self.assertEqual(lookups.detect_type(BTC_BECH32), "wallet")
        self.assertEqual(lookups.detect_type(ETH_ADDR), "wallet")
        self.assertEqual(lookups.detect_type(GR_IBAN), "iban")
        self.assertEqual(lookups.detect_type("GR16 0110 1250 0000 0001 2300 695"), "iban")

    def test_detect_existing_types_unchanged(self):
        self.assertEqual(lookups.detect_type("a@b.gr"), "email")
        self.assertEqual(lookups.detect_type("8.8.8.8"), "ip")
        self.assertEqual(lookups.detect_type("6971234567"), "phone")
        self.assertEqual(lookups.detect_type("example.com"), "domain")
        self.assertEqual(lookups.detect_type("torvalds"), "username")

    def test_invalid_wallet_and_iban_are_not_detected(self):
        self.assertNotEqual(lookups.detect_type(BTC_LEGACY[:-1] + "b"), "wallet")
        self.assertNotEqual(lookups.detect_type("GR1601101250000000012300696"), "iban")


class WalletValidationTests(unittest.TestCase):
    def test_btc_formats(self):
        self.assertEqual(lookups.classify_wallet(BTC_LEGACY), "btc")
        self.assertEqual(lookups.classify_wallet(BTC_BECH32), "btc")
        self.assertEqual(lookups.classify_wallet(BTC_TAPROOT), "btc")
        self.assertEqual(lookups.classify_wallet(BTC_BECH32.upper()), "btc")

    def test_eth_and_invalid(self):
        self.assertEqual(lookups.classify_wallet(ETH_ADDR), "eth")
        self.assertIsNone(lookups.classify_wallet("0x1234"))
        self.assertIsNone(lookups.classify_wallet(BTC_BECH32[:-1] + "q"))
        self.assertIsNone(lookups.classify_wallet("not-a-wallet"))


class IbanTests(unittest.TestCase):
    def test_mod97_known_valid(self):
        for iban in (GR_IBAN, "DE89370400440532013000", "GB29NWBK60161331926819"):
            self.assertTrue(lookups.is_valid_iban(iban), iban)

    def test_mod97_invalid_and_length(self):
        self.assertFalse(lookups.is_valid_iban("GR1601101250000000012300696"))
        self.assertFalse(lookups.is_valid_iban("GR160110125000000001230069"))  # short
        self.assertFalse(lookups.is_valid_iban("hello"))

    def test_format(self):
        self.assertEqual(lookups.format_iban(GR_IBAN),
                         "GR16 0110 1250 0000 0001 2300 695")


class NormalizeExtractTests(unittest.TestCase):
    def test_normalize_wallet_iban(self):
        self.assertEqual(entities.normalize_target("wallet", ETH_ADDR),
                         ETH_ADDR.lower())
        self.assertEqual(entities.normalize_target("wallet", BTC_LEGACY), BTC_LEGACY)
        self.assertEqual(
            entities.normalize_target("iban", "gr16 0110 1250 0000 0001 2300 695"),
            GR_IBAN)

    def test_extract_wallet_iban_checksum_valid_only(self):
        text = (f"Πληρωμή σε {BTC_LEGACY} ή {ETH_ADDR} ή IBAN {GR_IBAN}. "
                f"Άκυρο: {BTC_LEGACY[:-1]}b και GR1601101250000000012300696")
        found = {(e["type"], e["normalized"]) for e in entities.extract_entities(text)}
        self.assertIn(("wallet", BTC_LEGACY), found)
        self.assertIn(("wallet", ETH_ADDR.lower()), found)
        self.assertIn(("iban", GR_IBAN), found)
        self.assertNotIn(("iban", "GR1601101250000000012300696"), found)


class ParserTests(unittest.TestCase):
    def test_wayback_cdx(self):
        rows = [["timestamp", "original", "statuscode"],
                ["20020120142510", "http://example.com:80/", "200"],
                ["20261218020454", "https://example.com/", "200"]]
        summary = lookups.parse_wayback_cdx(rows)
        self.assertEqual(summary["count"], 2)
        self.assertEqual(summary["first"], "20020120142510")
        self.assertEqual(lookups.parse_wayback_cdx([])["count"], 0)

    def test_urlscan(self):
        data = {"total": 42, "results": [{
            "task": {"time": "2026-12-18T08:56:48.381Z", "uuid": "abc-123",
                     "url": "https://example.com/"},
            "page": {"url": "https://example.com/", "ip": "93.184.216.34",
                     "title": "Example Domain"}}]}
        summary = lookups.parse_urlscan(data)
        self.assertEqual(summary["total"], 42)
        self.assertEqual(summary["latest_ip"], "93.184.216.34")
        self.assertEqual(lookups.parse_urlscan({})["total"], None)

    def test_internetdb(self):
        items = lookups.parse_internetdb(
            {"ports": [53, 443], "hostnames": ["dns.google"], "tags": ["pqc"],
             "vulns": [], "cpes": []})
        values = {i["label"]: i["value"] for i in items}
        self.assertTrue(any("53, 443" in v for v in values.values()))

    def test_ripestat(self):
        items = lookups.parse_ripestat(
            {"data": {"asns": ["15169"], "prefix": "8.8.8.0/24"}},
            {"data": {"abuse_contacts": ["network-abuse@google.com"],
                      "authoritative_rir": "arin"}})
        text = " ".join(i["value"] for i in items)
        self.assertIn("8.8.8.0/24", text)
        self.assertIn("network-abuse@google.com", text)

    def test_btc_address(self):
        items = lookups.parse_btc_address({
            "chain_stats": {"funded_txo_sum": 5786361409, "spent_txo_sum": 0,
                            "tx_count": 67953},
            "mempool_stats": {"tx_count": 0}})
        self.assertIn("57.86361409 BTC", items[0]["value"])

    def test_eth_address(self):
        items = lookups.parse_eth_address(
            {"coin_balance": "4775092819788680024788", "is_contract": True,
             "ens_domain_name": None, "name": None},
            {"transactions_count": "3373"})
        text = " ".join(i["value"] for i in items)
        self.assertIn("4775.092820 ETH", text)
        self.assertIn("3373", text)

    def test_gravatar_profile_only_name_and_url(self):
        items = lookups.parse_gravatar_profile({"entry": [{
            "displayName": "Beau Lebens", "profileUrl": "https://gravatar.com/beau",
            "emails": [{"value": "secret@example.com"}],
            "currentLocation": "Somewhere"}]})
        text = " ".join(i["value"] for i in items)
        self.assertIn("Beau Lebens", text)
        self.assertNotIn("secret@example.com", text)
        self.assertNotIn("Somewhere", text)

    def test_github_profile(self):
        items = lookups.parse_github_profile({
            "name": "Linus Torvalds", "company": "Linux Foundation",
            "location": "Portland, OR", "blog": "", "public_repos": 13,
            "followers": 10, "following": 0,
            "created_at": "2011-09-03T15:26:22Z", "type": "User"})
        labels = [i["label"] for i in items]
        self.assertIn("Όνομα (GitHub)", labels)
        self.assertNotIn("Ιστότοπος (GitHub)", labels)


class LookupBehaviourTests(unittest.IsolatedAsyncioTestCase):
    async def test_iban_lookup_is_local_and_names_bank(self):
        result = await lookups.lookup_iban("GR16 0110 1250 0000 0001 2300 695")
        self.assertEqual(result["type"], "iban")
        self.assertEqual(result["target"], GR_IBAN)
        text = str(result)
        self.assertIn("Εθνική Τράπεζα", text)
        self.assertIn("Καμία ταυτοποίηση κατόχου", text)

    async def test_iban_lookup_rejects_bad_checksum(self):
        with self.assertRaises(lookups.LookupError_):
            await lookups.lookup_iban("GR1601101250000000012300696")

    async def test_wallet_lookup_rejects_invalid(self):
        with self.assertRaises(lookups.LookupError_):
            await lookups.lookup_wallet("bc1invalid")

    async def test_url_lookup_never_fetches_target(self):
        async def fake_wayback(client, url, caveats):
            return [{"label": "Wayback", "value": "fake"}]

        async def fake_urlscan(client, query, caveats):
            return [{"label": "urlscan", "value": "fake"}], "success"

        with mock.patch.object(lookups, "_wayback_items", fake_wayback), \
                mock.patch.object(lookups, "_urlscan_items", fake_urlscan):
            result = await lookups.lookup_url(
                "https://user:secret@example.com/path?a=1#frag")
        self.assertEqual(result["target"], "https://example.com/path?a=1")
        self.assertNotIn("secret", str(result))
        self.assertIn({"type": "domain", "value": "example.com"},
                      result["entities"])
        self.assertTrue(any("Καταγραφή" in c for c in result["caveats"]))

    async def test_email_offline_dns_is_unknown_not_absent(self):
        async def failed_dns(domain, rtype):
            return [], "timeout"

        async def no_age(domain, caveats):
            return []

        async def no_social(email, domain, free, caveats):
            return [], [], []

        def handler(request):
            return httpx.Response(404)

        transport = httpx.MockTransport(handler)
        real_client = httpx.AsyncClient

        def client_factory(**kw):
            kw.pop("proxy", None)
            kw.pop("verify", None)
            kw["transport"] = transport
            return real_client(**kw)

        with mock.patch.object(lookups, "dns_records_provider_status", failed_dns), \
                mock.patch.object(lookups.deep, "domain_age_items", no_age), \
                mock.patch.object(lookups.social, "email_social_items", no_social), \
                mock.patch.object(lookups.httpx, "AsyncClient", client_factory):
            result = await lookups.lookup_email("someone@example.gr")
        text = str(result)
        self.assertIn("Άγνωστο — η DNS πηγή δεν απάντησε", text)
        self.assertIn("MX: άγνωστο", result["summary"])
        self.assertEqual(result["provider_status"][0]["status"], "timeout")

    async def test_wordpress_typo_redirect_is_not_found(self):
        def handler(request):
            if "typo" in str(request.url):
                return httpx.Response(200, text="typo page")
            return httpx.Response(
                302, headers={"Location": "https://wordpress.com/typo/?subdomain=x"})

        from app import capture as capture_mod

        async def identity(url, **kw):
            return url

        async with httpx.AsyncClient(
                transport=httpx.MockTransport(handler)) as client:
            with mock.patch.object(capture_mod, "validate_url", identity):
                item = await lookups._check_profile(
                    client, "WordPress.com", "https://x.wordpress.com/",
                    True)
        self.assertEqual(item["status"], "not-found")

    async def test_dns_nxdomain_is_empty_not_failed(self):
        class FakeResolver:
            lifetime = None

            async def resolve(self, domain, rtype):
                raise lookups.dns.resolver.NXDOMAIN()

        with mock.patch.object(lookups.dns.asyncresolver, "Resolver",
                               FakeResolver):
            records, failed = await lookups.dns_records_status(
                "nonexistent.example", "A")
        self.assertEqual(records, [])
        self.assertFalse(failed)

    async def test_profile_network_failure_is_unknown(self):
        def handler(request):
            raise httpx.ConnectError("offline", request=request)

        async with httpx.AsyncClient(
                transport=httpx.MockTransport(handler)) as client:
            item = await lookups._check_profile(
                client, "GitHub", "https://github.com/x", True)
        self.assertEqual(item["status"], "unknown")


if __name__ == "__main__":
    unittest.main()
