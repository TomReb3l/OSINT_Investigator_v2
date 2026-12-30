"""Local wallet and IP lists, and the temporary-mail domain list."""
import asyncio
import json
import os
import tempfile
import unittest
from unittest import mock

from app import address_lists, lookups, modules

LISTED = "1BoatSLRHtKNngkdXEeobR76b53LETtpyT"


def run(coroutine):
    return asyncio.run(coroutine)


class _Base(unittest.TestCase):
    """An empty data directory with list downloads switched off."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        for patcher in (
                mock.patch.dict(os.environ, {"DATA_DIR": folder.name,
                                             "OSINT_LIST_DOWNLOADS": "false"}),
                mock.patch.object(modules, "allowed", lambda _m: True)):
            patcher.start()
            self.addCleanup(patcher.stop)
        for source in self.sources():
            source.reset()

    @staticmethod
    def sources():
        return (address_lists.RANSOMWHERE, *address_lists.DROP,
                *(source for _name, source in address_lists.CLOUDS))

    def install(self, source, text):
        source.path().parent.mkdir(parents=True, exist_ok=True)
        source.path().write_text(text, encoding="utf-8")

    def install_ranges(self):
        drop4, drop6 = address_lists.DROP
        self.install(drop4, '{"cidr":"198.51.100.0/24","sblid":"SBL1"}\n'
                            '{"type":"metadata"}\n')
        self.install(drop6, '{"cidr":"2001:db8:1::/48","sblid":"SBL2"}\n')
        aws, cloudflare4, cloudflare6 = (s for _n, s in address_lists.CLOUDS)
        self.install(aws, json.dumps({
            "prefixes": [{"ip_prefix": "203.0.113.0/24"}],
            "ipv6_prefixes": [{"ipv6_prefix": "2001:db8:2::/48"}]}))
        self.install(cloudflare4, "192.0.2.0/24\n")
        self.install(cloudflare6, "2001:db8:3::/48\n")


class Ransomwhere(_Base):
    def check(self, address):
        self.install(address_lists.RANSOMWHERE, json.dumps({"result": [
            {"address": LISTED, "blockchain": "bitcoin", "family": "Test"}]}))
        caveats = []
        return run(address_lists.ransomware_items(address, caveats)), caveats

    def test_listed_and_unlisted(self):
        items, caveats = self.check(LISTED)
        self.assertEqual((items[0]["status"], items[0]["value"]),
                         ("found", "Test"))
        self.assertTrue(caveats)
        items, _ = self.check("1AnotherAddress")
        self.assertEqual(items[0]["status"], "not-found")

    def test_missing_or_broken_list_is_unknown(self):
        items = run(address_lists.ransomware_items(LISTED, []))
        self.assertEqual(items[0]["status"], "unknown")
        self.install(address_lists.RANSOMWHERE, "<html>maintenance</html>")
        items = run(address_lists.ransomware_items(LISTED, []))
        self.assertEqual(items[0]["status"], "unknown")


class IpRanges(_Base):
    def check(self, ip):
        items = run(address_lists.ip_list_items(ip, []))
        return {i["module"]: i for i in items}

    def test_matches_in_both_ip_versions(self):
        self.install_ranges()
        for ip, ref in (("198.51.100.7", "SBL1"), ("2001:db8:1::5", "SBL2")):
            drop = self.check(ip)["spamhaus_drop"]
            self.assertEqual(drop["status"], "found")
            self.assertIn(ref, drop["value"])
        for ip, company in (("203.0.113.9", "AWS"),
                            ("192.0.2.9", "Cloudflare"),
                            ("2001:db8:3::1", "Cloudflare")):
            self.assertTrue(
                self.check(ip)["cloud_ranges"]["value"].startswith(company))

    def test_clean_address(self):
        self.install_ranges()
        self.assertEqual({i["status"] for i in self.check("8.8.8.8").values()},
                         {"not-found"})

    def test_a_missing_file_is_not_a_clean_result(self):
        self.install_ranges()
        address_lists.DROP[1].path().unlink()
        self.assertEqual(self.check("8.8.8.8")["spamhaus_drop"]["status"],
                         "unknown")
        # A hit in the readable file still counts.
        self.assertEqual(
            self.check("198.51.100.7")["spamhaus_drop"]["status"], "found")

    def test_disabled_modules_add_nothing(self):
        with mock.patch.object(modules, "allowed", lambda _m: False):
            self.assertEqual(run(address_lists.ip_list_items("8.8.8.8", [])), [])


class DisposableDomains(unittest.TestCase):
    def test_vendored_list_is_used(self):
        self.assertGreater(len(lookups.DISPOSABLE), 1000)
        self.assertIn("mailinator.com", lookups.DISPOSABLE)
        self.assertNotIn("gmail.com", lookups.DISPOSABLE)


if __name__ == "__main__":
    unittest.main()
