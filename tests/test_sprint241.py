"""v2.26.0 external-links audit + crypto wallet fix.

Wallet root causes fixed: only BTC/ETH were recognised (TRON/LTC/DOGE/
XRP/SOL fell through to username probes -> «no results»), ETH had a
single Blockscout source that Cloudflare-blocks datacenter IPs, and
wallet findings were hidden behind collapsed details (not in the
simple numbered flow).
"""
import asyncio
import re
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch
from urllib.parse import quote, urlparse

from app import lookups, modules

ROOT = Path(__file__).resolve().parent.parent
JS = (ROOT / "static/app.js").read_text(encoding="utf-8")

WALLETS = {
    "btc": "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
    "eth": "0xde0B295669a9FD93d5F28D9Ec85E40f4cb697BAe",
    "trx": "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t",
    "ltc": "LKDxGDJq5fF4FohAB8zJH24mDDNHDNtqsE",
    "doge": "DH5yaieqoZN36fDVciNyRueRGvGLR3mr7L",
    "xrp": "rEb8TK3gBgk5auZkwc6sHnwrGVJH8DuaLh",
    "sol": "So11111111111111111111111111111111111111112",
}


class TestWalletDetection(unittest.TestCase):
    def test_all_chains_detected_as_wallet(self):
        for chain, addr in WALLETS.items():
            self.assertEqual(lookups.classify_wallet(addr), chain, addr)
            self.assertEqual(lookups.detect_type(addr), "wallet", addr)

    def test_uri_and_whitespace_normalised(self):
        self.assertEqual(
            lookups.classify_wallet(
                "bitcoin:1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa?amount=1"), "btc")
        self.assertEqual(lookups.classify_wallet(" TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t "),
                         "trx")

    def test_invalid_checksum_not_wallet(self):
        self.assertIsNone(lookups.classify_wallet(
            "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6u"))

    def test_generic_wallet_never_blank_on_api_failure(self):
        async def run():
            with patch.object(modules, "allowed", return_value=True), \
                    patch.object(lookups, "_generic_wallet_items",
                                 new=AsyncMock(side_effect=RuntimeError("down"))):
                return await lookups.lookup_wallet(WALLETS["trx"])
        result = asyncio.run(run())
        self.assertEqual(result["type"], "wallet")
        items = [i for s in result["sections"] for i in s["items"]]
        links = [l for s in result["sections"] for l in s["links"]]
        self.assertTrue(any("TRON" in i["value"] for i in items))
        self.assertTrue(any(i.get("status") == "unknown" for i in items))
        self.assertTrue(any("tronscan.org" in l["url"] for l in links))

    def test_generic_wallet_balance_fixture(self):
        async def run():
            with patch.object(modules, "allowed", return_value=True), \
                    patch.object(
                    lookups, "_generic_wallet_items",
                    new=AsyncMock(return_value=(
                        [{"label": "Υπόλοιπο (on-chain)", "value": "1.500000 TRX"}],
                        "TronGrid API (δημόσιο)"))):
                return await lookups.lookup_wallet(WALLETS["trx"])
        result = asyncio.run(run())
        values = [i["value"] for s in result["sections"] for i in s["items"]]
        self.assertIn("1.500000 TRX", values)

    def test_wallet_in_simple_flow(self):
        self.assertIn('"wallet","iban"', JS)
        self.assertIn("υπόλοιπο|balance", JS)


class TestLinkTemplates(unittest.TestCase):
    def test_social_platforms_46_and_encoded(self):
        self.assertEqual(len(lookups.PLATFORMS) +
                         len(lookups.MANUAL_PROFILE_LINKS), 46)
        for _name, tpl, *_rest in (lookups.PLATFORMS +
                                   lookups.MANUAL_PROFILE_LINKS):
            url = tpl.format(u=quote("demo user"))
            parsed = urlparse(url)
            self.assertEqual(parsed.scheme, "https", url)
            self.assertTrue(parsed.netloc, url)
            self.assertNotIn(" ", url)
            self.assertNotIn("{u}", url)

    def test_no_numeric_id_templates_for_username(self):
        joined = " ".join(t for _n, t in lookups.MANUAL_PROFILE_LINKS)
        self.assertNotIn("discord.com/users/{u}", joined)
        self.assertNotIn("strava.com/athletes/{u}", joined)

    def test_all_static_external_urls_well_formed(self):
        bad = []
        for path in list((ROOT / "app").glob("*.py")) + [ROOT / "static/app.js"]:
            text = path.read_text(encoding="utf-8")
            for url in re.findall(r"https?://[A-Za-z0-9][^\s\"'`)\\]*", text):
                url = url.rstrip(".,;")
                if "{" in url or "%" in url and "{q}" in url:
                    continue
                parsed = urlparse(url)
                if not parsed.netloc or " " in url:
                    bad.append((path.name, url))
        self.assertEqual(bad, [])

    def test_search_links_encoded(self):
        links = lookups._links_search('"demo target"')
        self.assertGreaterEqual(len(links), 3)
        for link in links:
            self.assertNotIn(" ", link["url"])
            self.assertTrue(link["url"].startswith("https://"))


if __name__ == "__main__":
    unittest.main()


class TestProxyDns(unittest.TestCase):
    def test_proxy_resolves_skips_local_dns_but_blocks_literals(self):
        import asyncio
        from app import capture
        # Public hostname passes without local DNS when proxy resolves.
        url = asyncio.run(capture.validate_url(
            "https://mempool.space/api/address/x", proxy_resolves=True))
        self.assertIn("mempool.space", url)
        # IP-literal private target still blocked even with proxy.
        with self.assertRaises(capture.CaptureError):
            asyncio.run(capture.validate_url(
                "https://192.168.1.1/admin", proxy_resolves=True))
        with self.assertRaises(capture.CaptureError):
            asyncio.run(capture.validate_url(
                "https://localhost/admin", proxy_resolves=True))
