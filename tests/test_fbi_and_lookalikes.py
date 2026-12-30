"""FBI Wanted local list and lookalike domain checks."""
import asyncio
import json
import os
import tempfile
import unittest
from unittest import mock

import httpx

from app import fbi_wanted, i18n, lookalikes, modules


def run(coroutine):
    return asyncio.run(coroutine)


class _Base(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        for patcher in (
                mock.patch.dict(os.environ, {"DATA_DIR": folder.name,
                                             "OSINT_LIST_DOWNLOADS": "false"}),
                mock.patch.object(modules, "allowed", lambda _m: True)):
            patcher.start()
            self.addCleanup(patcher.stop)
        fbi_wanted.FBI.reset()


class FbiWanted(_Base):
    ROWS = [{"title": "IVAN SAMPLEV", "aliases": ["Pseudo Vanya"],
             "poster_classification": "missing", "url": "https://fbi.gov/x"}]

    def check(self, *names):
        path = fbi_wanted.FBI.path()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"items": self.ROWS}), encoding="utf-8")
        return run(fbi_wanted.wanted_items([], names=names))

    def test_match_is_possible_and_states_the_category(self):
        for name in ("Samplev Ivan", "Pseudo Vanya"):
            items = self.check(name)
            self.assertEqual(items[0]["status"], "possible")
            label = items[0]["label"]
            self.assertIn("πιθαν", label.lower())
            self.assertIn("possible", i18n.translate_text(label, "en").lower())
            self.assertEqual(items[1]["value"], "αγνοούμενος")

    def test_single_word_or_other_name_does_not_match(self):
        for name in ("Samplev", "Nobody Else"):
            self.assertEqual(self.check(name)[0]["status"], "not-found")

    def test_no_list_is_unknown(self):
        items = run(fbi_wanted.wanted_items([], names=["Ivan Samplev"]))
        self.assertEqual(items[0]["status"], "unknown")

    def download(self, handler):
        client = httpx.AsyncClient
        def factory(**kwargs):
            return client(transport=httpx.MockTransport(handler))
        with mock.patch.object(fbi_wanted.httpx, "AsyncClient", factory):
            run(fbi_wanted.FBI.download(fbi_wanted.FBI.path()))

    def test_download_collects_every_page(self):
        def handler(request):
            page = request.url.params["page"]
            return httpx.Response(200, json={
                "total": 2, "items": [{"title": f"PAGE {page}"}]})
        self.download(handler)
        saved = json.loads(fbi_wanted.FBI.path().read_text(encoding="utf-8"))
        self.assertEqual([r["title"] for r in saved["items"]],
                         ["PAGE 1", "PAGE 2"])

    def test_failed_page_keeps_no_partial_list(self):
        def handler(request):
            if request.url.params["page"] == "2":
                return httpx.Response(429)
            return httpx.Response(200, json={"total": 2, "items": [{}]})
        with self.assertRaises(httpx.HTTPStatusError):
            self.download(handler)
        self.assertFalse(fbi_wanted.FBI.path().exists())


class Lookalikes(_Base):
    def check(self, answers, default=([], "no-result")):
        async def resolve(name, _rtype):
            return answers.get(name, default)
        return run(lookalikes.lookalike_items("example.com", resolve))

    def test_candidates_are_bounded_variants(self):
        names = lookalikes.candidates("example.com")
        self.assertIn("examp1e.com", names)
        self.assertIn("example.net", names)
        self.assertNotIn("example.com", names)
        self.assertLessEqual(len(names), lookalikes.MAX_CANDIDATES)
        self.assertEqual(lookalikes.candidates("ab.com"), [])

    def test_resolving_variant_is_only_possible(self):
        items = self.check({"examp1e.com": (["192.0.2.1"], "success")})
        label = items[0]["label"]
        self.assertIn("πιθαν", label.lower())
        self.assertIn("possible", i18n.translate_text(label, "en").lower())
        self.assertEqual([(i["value"], i["status"]) for i in items],
                         [("examp1e.com · 192.0.2.1", "possible")])

    def test_failures_are_unknown_not_clean(self):
        self.assertEqual(self.check({})[0]["status"], "not-found")
        items = self.check({}, default=([], "timeout"))
        self.assertEqual([i["status"] for i in items], ["unknown"])
        items = self.check({}, default=([], "skipped"))
        self.assertEqual(items[0]["provider_status"], "skipped")


if __name__ == "__main__":
    unittest.main()
