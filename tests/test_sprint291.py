"""v2.31.14: Hacker News false-positive fix + social soft-404 audit."""
import asyncio
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="osint-test291-"))
os.environ["MONITORING_SCHEDULER"] = "false"

import httpx  # noqa: E402

from app import capture as capture_mod  # noqa: E402
from app import deep, guide, lookups  # noqa: E402
from app.paths import VERSION  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
HTML = (ROOT / "static/index.html").read_text(encoding="utf-8")


async def _identity(url, **kw):
    return url


def _run_check(handler, name, url, reliable=True):
    async def go():
        async with httpx.AsyncClient(
                transport=httpx.MockTransport(handler)) as client:
            with mock.patch.object(capture_mod, "validate_url", _identity):
                return await lookups._check_profile(client, name, url, reliable)
    return asyncio.run(go())


class HackerNewsTests(unittest.TestCase):
    def test_status_payload_rules(self):
        self.assertEqual(lookups.hacker_news_status(None, "pg"), "not-found")
        self.assertEqual(
            lookups.hacker_news_status({"id": "pg"}, "pg"), "found")
        self.assertEqual(
            lookups.hacker_news_status({"id": True}, "pg"), "found")
        # Case-sensitive: PG is not pg.
        self.assertEqual(
            lookups.hacker_news_status({"id": "PG"}, "pg"), "unknown")
        self.assertEqual(lookups.hacker_news_status({}, "pg"), "unknown")
        self.assertEqual(lookups.hacker_news_status([], "pg"), "unknown")

    def test_existing_user_found_via_official_api(self):
        seen = []

        def handler(request):
            seen.append(str(request.url))
            return httpx.Response(200, json={"id": True, "karma": True})

        item = _run_check(handler, "Hacker News",
                          "https://news.ycombinator.com/user?id=pg")
        self.assertEqual(item["status"], "found")
        self.assertEqual(item["url"],
                         "https://news.ycombinator.com/user?id=pg")
        self.assertIn("hacker-news.firebaseio.com/v0/user/pg.json", seen[0])
        self.assertIn("shallow=true", seen[0])

    def test_missing_user_null_is_not_found_not_html_200(self):
        def handler(request):
            # Official API missing user: HTTP 200 + JSON null. The HTML
            # profile page would also be 200 ("No such user.") and must
            # never be used as proof of existence.
            return httpx.Response(200, content=b"null",
                                  headers={"content-type": "application/json"})

        item = _run_check(
            handler, "Hacker News",
            "https://news.ycombinator.com/user?id=no-such-user-291")
        self.assertEqual(item["status"], "not-found")
        self.assertEqual(item["value"], "Δεν βρέθηκε δημόσιος χρήστης")

    def test_api_failure_is_unknown(self):
        def handler(request):
            return httpx.Response(503, text="down")

        item = _run_check(handler, "Hacker News",
                          "https://news.ycombinator.com/user?id=pg")
        self.assertEqual(item["status"], "unknown")

    def test_metadata_missing_user_not_found(self):
        def handler(request):
            url = str(request.url)
            if "hacker-news.firebaseio.com" in url:
                return httpx.Response(200, content=b"null")
            return httpx.Response(404, json={})

        real_client = httpx.AsyncClient

        def factory(**kw):
            kw.pop("proxy", None)
            kw.pop("verify", None)
            kw["transport"] = httpx.MockTransport(handler)
            return real_client(**kw)

        caveats = []
        with mock.patch.object(deep.modules, "allowed", lambda _m: True), \
                mock.patch.object(deep.httpx, "AsyncClient", factory):
            items = asyncio.run(
                deep.username_metadata_items("no-such-user-291", caveats))
        hn = [i for i in items if i["label"].startswith("Hacker News")]
        self.assertEqual(len(hn), 1)
        self.assertEqual(hn[0]["status"], "not-found")


class SocialAuditTests(unittest.TestCase):
    def test_soft_404_title_is_not_found(self):
        def handler(request):
            return httpx.Response(
                200, text="<html><title>User not found</title>"
                          "<h1>No such user</h1></html>")

        item = _run_check(handler, "Chess.com",
                          "https://www.chess.com/member/nope291")
        self.assertEqual(item["status"], "not-found")

    def test_bio_phrase_does_not_downgrade_real_profile(self):
        def handler(request):
            return httpx.Response(
                200, text="<html><title>realuser</title>"
                          "<p>user not found is my favourite error</p></html>")

        item = _run_check(handler, "GitHub", "https://github.com/realuser")
        self.assertEqual(item["status"], "found")

    def test_redirect_to_login_is_unknown(self):
        def handler(request):
            if str(request.url).endswith("/login"):
                return httpx.Response(200, text="<title>Sign in</title>")
            return httpx.Response(
                302, headers={"Location": "https://example.com/login"})

        item = _run_check(handler, "Patreon",
                          "https://www.patreon.com/nope291")
        self.assertEqual(item["status"], "unknown")

    def test_subdomain_root_profile_still_found(self):
        def handler(request):
            return httpx.Response(200, text="<title>my blog</title>")

        item = _run_check(handler, "Tumblr", "https://realuser.tumblr.com/")
        self.assertEqual(item["status"], "found")

    def test_all_46_platform_links_https_and_encoded(self):
        templates = [t for _, t, _ in lookups.PLATFORMS] + \
                    [t for _, t in lookups.MANUAL_PROFILE_LINKS]
        self.assertEqual(len(templates), 46)
        self.assertEqual(len(set(templates)), 46)
        for tpl in templates:
            self.assertTrue(tpl.startswith("https://"), tpl)
        confirmed = [n for n, _, r in lookups.PLATFORMS if r]
        possible = [n for n, _, r in lookups.PLATFORMS if not r]
        self.assertEqual(len(confirmed), 12)
        self.assertEqual(len(possible), 16)
        self.assertIn("Hacker News", confirmed)

    def test_version_and_whats_new(self):
        self.assertEqual(VERSION, "2.31.14")
        self.assertIn("/static/app.js?v=2.31.14", HTML)
        self.assertIn("/static/styles.css?v=2.31.14", HTML)
        self.assertIn("v2.31.14", str(guide.guide_view("el")))
        self.assertIn("v2.31.14", str(guide.guide_view("en")))
        self.assertIn("Version 2.31.14",
                      (ROOT / "README.md").read_text(encoding="utf-8"))
        self.assertIn("## 2.31.14",
                      (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
