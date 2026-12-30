"""1.3.0 sources: favicon fingerprint and Common Crawl. No live calls."""
import asyncio
import os
import tempfile
import unittest
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="osint-cc-"))

from app import capture, extra_sources, favicon, i18n, modules, source_items  # noqa: E402


class _Response:
    def __init__(self, status, *, payload=None, text="", content=b"",
                 headers=None):
        self.status_code, self._payload, self.text = status, payload, text
        self.content, self.headers = content, headers or {}

    def json(self):
        return self._payload


class _Client:
    """Returns the queued responses in order (or raises them)."""

    def __init__(self, *responses):
        self.responses, self.calls = list(responses), []

    async def get(self, url, **kwargs):
        self.calls.append((url, kwargs))
        response = self.responses.pop(0)
        if isinstance(response, Exception):
            raise response
        return response


class Murmur(unittest.TestCase):
    """Reference values of the ``mmh3`` library (MurmurHash3 x86 32, seed 0)."""

    def test_known_values(self):
        for data, expected in ((b"", 0), (b"foo", -156908512),
                               (b"hello", 613153351)):
            self.assertEqual(favicon.murmur3_32(data), expected, data)

    def test_shodan_hash_uses_wrapped_base64(self):
        self.assertEqual(favicon.shodan_hash(b"x" * 100),
                         favicon.murmur3_32(
                             b"eHh4" * 19 + b"\n" + b"eHh4" * 14 + b"eA==\n"))


class Favicon(unittest.TestCase):
    def item(self, response):
        async def get(_client, url, **_kwargs):
            self.assertEqual(url, "https://example.org/favicon.ico")
            if isinstance(response, Exception):
                raise response
            return response
        with mock.patch.object(capture, "safe_get", get):
            return asyncio.run(favicon.favicon_item("example.org"))

    def test_icon_gives_hash_and_pivot_link(self):
        item = self.item(_Response(200, content=b"icon",
                                   headers={"content-type": "image/x-icon"}))
        self.assertEqual(item["provider_status"], "success")
        self.assertIn(str(favicon.shodan_hash(b"icon")), item["value"])
        self.assertIn("http.favicon.hash", item["url"])

    def test_html_answer_or_404_is_not_an_icon(self):
        for response in (
                _Response(200, content=b"<html>",
                          headers={"content-type": "text/html; charset=utf-8"}),
                _Response(404), _Response(200)):
            self.assertEqual(self.item(response)["status"], "not-found")

    def test_failure_is_unknown(self):
        for response in (_Response(503), TimeoutError()):
            self.assertEqual(self.item(response)["status"], "unknown")


class CommonCrawl(unittest.TestCase):
    COLLECTIONS = [{"id": "CC-MAIN-2026-50",
                    "cdx-api": "https://index.commoncrawl.org/CC-MAIN-2026-50-index"}]
    LINES = (
        '{"url": "https://example.org/", "timestamp": "20261201101010"}\n'
        '{"url": "https://old.example.org/a", "timestamp": "20261105000000"}\n'
        'not json\n'
        '{"url": "https://notexample.org/", "timestamp": "20261110000000"}\n')

    def setUp(self):
        for patcher in (mock.patch.object(modules, "allowed", lambda _m: True),
                        mock.patch.dict(source_items.MIN_INTERVAL, clear=True)):
            patcher.start()
            self.addCleanup(patcher.stop)

    def lookup(self, *responses):
        client, caveats = _Client(*responses), []
        items, hosts = asyncio.run(extra_sources.commoncrawl_items(
            client, "example.org", caveats))
        return items, hosts, caveats, client

    def test_captures_and_hosts_of_this_domain_only(self):
        items, hosts, _, client = self.lookup(
            _Response(200, payload=self.COLLECTIONS),
            _Response(200, text=self.LINES))
        self.assertEqual(hosts, ["example.org", "old.example.org"])
        self.assertEqual(items[0]["value"],
                         "3 καταγραφές στο CC-MAIN-2026-50 · 20261105–20261201")
        self.assertNotIn("verified", items[0])
        self.assertEqual(client.calls[1][1]["params"]["matchType"], "domain")
        self.assertEqual(
            i18n.translate_text(items[0]["value"], "en"),
            "3 captures in CC-MAIN-2026-50 · 20261105–20261201")

    def test_no_captures_is_not_found(self):
        items, hosts, caveats, _ = self.lookup(
            _Response(200, payload=self.COLLECTIONS),
            _Response(404, text='{"message": "No Captures found for: x"}'))
        self.assertEqual((items[0]["status"], hosts, caveats),
                         ("not-found", [], []))

    def test_errors_are_unknown(self):
        for responses in ((_Response(503),), (TimeoutError(),),
                          (_Response(200, payload=self.COLLECTIONS),
                           _Response(404, text="proxy error"))):
            items, _, caveats, _ = self.lookup(*responses)
            self.assertEqual(items[0]["status"], "unknown")
            self.assertTrue(caveats)


if __name__ == "__main__":
    unittest.main()
