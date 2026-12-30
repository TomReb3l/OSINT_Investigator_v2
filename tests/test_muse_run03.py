"""1.5.1: regressions reported by the MUSE RUN 03 test of 1.5.0."""
from __future__ import annotations

import asyncio
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("OSINT_LIST_DOWNLOADS", "false")
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app import entities, i18n, lookups, platforms  # noqa: E402

V6 = "2606:4700:4700::1111"


class BracketedIPv6(unittest.TestCase):
    def test_domain_card_accepts_bracketed_and_url_forms(self):
        seen = []

        async def fake_ip(target):
            seen.append(target)
            return {"type": "ip", "target": target, "summary": "", "sections": [],
                    "caveats": [], "sources": [], "entities": []}

        with mock.patch.dict(lookups.LOOKUP_FUNCS, {"ip": fake_ip}):
            for target in (f"http://[{V6}]/", f"[{V6}]", V6, "http://192.0.2.1/a"):
                asyncio.run(lookups.investigate(target, "domain"))
        self.assertEqual(seen, [V6, V6, V6, "192.0.2.1"])

    def test_url_keeps_its_brackets(self):
        self.assertEqual(entities.normalize_target("url", f"http://[{V6}]:8080/x"),
                         f"http://[{V6}]:8080/x")


class ApiConfirmedHits(unittest.TestCase):
    def test_note_only_where_an_api_answered(self):
        base = {"name": "Demo", "url": "https://demo.example/{u}", "verified": "x"}
        plain = platforms._found_item(base, "demo")
        viaapi = platforms._found_item({**base, "probe": "https://demo.example/api"},
                                       "demo")
        self.assertEqual(plain["value"], "https://demo.example/demo")
        self.assertEqual(viaapi["url"], plain["url"])
        self.assertNotRegex(i18n.translate_text(viaapi["value"], "en"), "[α-ω]")

    def test_empty_page_site_is_manual(self):
        tiers = {s["name"]: s["tier"] for s in platforms.catalogue()}
        self.assertEqual(tiers["DonationAlerts"], "manual")


class BackgroundPivotRun(unittest.TestCase):
    """The request must not stay open for the length of the run (502)."""

    @classmethod
    def setUpClass(cls):
        from fastapi.testclient import TestClient
        from app import main
        cls.main = main
        cls.env = mock.patch.dict(os.environ, {"AUTH_ENABLED": "false"})
        cls.env.start()
        cls.client = TestClient(main.app)
        cls.client.__enter__()

    @classmethod
    def tearDownClass(cls):
        cls.client.__exit__(None, None, None)
        cls.env.stop()

    def _case(self, title, hosts):
        case = self.client.post("/api/cases", json={"title": title}).json()
        self.main.store_investigation(
            {"type": "domain", "target": f"{title}.example", "summary": "",
             "sections": [], "caveats": [], "sources": [],
             "entities": [{"type": "domain", "value": h} for h in hosts]},
            case["id"], "ανεπιβεβαίωτο", "admin")
        return f"/api/cases/{case['id']}/deep-pivot", case["id"]

    def _status(self, url, until):
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            status = self.client.get(f"{url}/status").json()
            if until(status):
                return status
            time.sleep(0.05)
        self.fail("the run did not get there")

    def test_start_stop_and_outcome(self):
        async def slow(target, type_, **options):
            await asyncio.sleep(0.5)
            return {"type": type_, "target": target, "summary": "", "sections": [],
                    "caveats": [], "sources": [], "entities": []}

        url, case_id = self._case("bg", ["a.bg.example", "b.bg.example",
                                         "c.bg.example"])
        listed = self.client.get(f"/api/pivots?case_id={case_id}").json()
        self.assertTrue(all(p["score"] and p["why"] for p in listed), listed)
        pending = len(listed)
        with mock.patch.object(lookups, "investigate", slow):
            started = self.client.post(
                url, json={"confirm_count": pending, "background": True}).json()
            self.assertEqual(started, {"needs_confirmation": False, "started": True})
            left = len(self.client.get(
                f"/api/pivots?case_id={case_id}&status=pending").json())
            again = self.client.post(url, json={"confirm_count": left})
            self.assertEqual(again.status_code, 409, again.text)
            self.assertTrue(self.client.post(f"{url}/cancel").json()["cancelling"])
            status = self._status(url, lambda s: not s["running"])
        outcome = status["outcome"]
        self.assertEqual(outcome["stop_reason"], "cancelled")
        self.assertEqual(outcome["done"] + outcome["pending_count"], pending)
        self.assertLess(outcome["done"], pending)


class FrontendSources(unittest.TestCase):
    """Guards for two UI findings that have no Python behaviour."""

    js = (ROOT / "static" / "app.js").read_text(encoding="utf-8")

    def test_name_company_card_can_send_company(self):
        self.assertEqual(self.js.count("selectedType(value)"), 3)
        self.assertIn("AKTIENGESELLSCHAFT", self.js)

    def test_platform_counter_ignores_api_rows(self):
        self.assertIn('toLowerCase() === platform.toLowerCase()', self.js)


if __name__ == "__main__":
    unittest.main()
