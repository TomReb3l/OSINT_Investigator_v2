"""v2.31.23 provider/classification QA-011/QA-012/QA-018/QA-019.

All network access is mocked; no new providers or requests are added.
"""
import asyncio
import unittest
from unittest.mock import AsyncMock, patch

import httpx

from app import deep, keyed_sources, lookups, provider_status, social


class AggregateAndCounterTests(unittest.TestCase):
    def test_partial_local_manual_aggregation(self):
        agg = provider_status.aggregate_status
        self.assertEqual(agg(["success", "timeout"]), "partial")
        self.assertEqual(agg(["success", "skipped"]), "partial")
        self.assertEqual(agg(["success", "no-result"]), "success")
        self.assertEqual(agg(["no-result", "timeout"]), "timeout")
        self.assertEqual(agg(["local", "local"]), "local")
        self.assertEqual(agg(["manual"]), "manual")
        self.assertEqual(agg(["answered"]), "success")   # legacy alias
        self.assertEqual(agg(["link-only"]), "manual")   # legacy alias

    def test_merge_dedupes_and_counts(self):
        entries = [
            {"name": "crt.sh", "status": "success", "module": "crtsh"},
            {"name": "crt.sh (πιστοποιητικά)", "status": "timeout"},
            {"name": "Wayback Machine", "status": "no-result"},
            {"name": "Τοπικός έλεγχος", "status": "local"},
            {"name": "Χειροκίνητος έλεγχος", "status": "manual"},
            {"name": "Module X", "status": "requires-key"},
        ]
        merged = provider_status.merge_entries(entries)
        self.assertEqual(len(merged), 5)
        self.assertEqual(merged[0]["status"], "partial")
        counts = provider_status.status_counts(entries)
        self.assertEqual(counts["total"], 5)
        self.assertEqual(counts["partial"], 1)
        self.assertEqual(counts["answered"], 2)      # partial + no-result
        self.assertEqual(counts["failed_total"], 0)  # partial is not failed
        self.assertEqual(counts["local"], 1)
        self.assertEqual(counts["manual"], 1)
        self.assertEqual(counts["skipped"], 1)       # requires-key folds in

    def test_source_status_no_dup_no_missing_crt_wayback(self):
        result = {
            "sources": ["DNS", "crt.sh (πιστοποιητικά)", "Wayback Machine",
                        "urlscan.io (δημόσια αναζήτηση)"],
            "caveats": [],
            "provider_status": [
                {"name": "DNS", "status": "partial", "module": "dns"},
                {"name": "crt.sh", "status": "success", "module": "crtsh"},
                {"name": "Wayback Machine", "status": "partial",
                 "module": "wayback"},
                {"name": "urlscan.io (δημόσια αναζήτηση)",
                 "status": "no-result", "module": "urlscan"},
                provider_status.manual_entry("Passive DNS", count=3),
            ],
            "sections": [{"title": "x", "items": [
                {"label": "crt.sh", "value": "ok", "provider": "crt.sh",
                 "provider_status": "success"},
                {"label": "Wayback — CDX", "value": "ok",
                 "provider": "Wayback Machine",
                 "provider_status": "success"},
            ], "links": []}],
        }
        out = lookups._source_status(result)
        names = [x["name"] for x in out]
        self.assertEqual(len(names), len(set(names)))
        by_name = {x["name"]: x["status"] for x in out}
        self.assertEqual(by_name["crt.sh"], "success")
        self.assertEqual(by_name["Wayback Machine"], "partial")
        self.assertEqual(by_name["Passive DNS"], "manual")
        counts = provider_status.status_counts(out)
        self.assertEqual(counts["total"], 5)
        self.assertEqual(counts["answered"], 4)
        self.assertEqual(counts["manual"], 1)


class CrtshTests(unittest.TestCase):
    DATA = [
        {"id": 111, "serial_number": "0abc", "issuer_name": "C=US, O=Let's Encrypt",
         "common_name": "www.example.gr",
         "name_value": "www.example.gr\n*.example.gr\nadmin@example.gr\n"
                       "https://example.gr/x\n192.0.2.1",
         "not_before": "2026-01-01T00:00:00",
         "not_after": "2026-04-01T00:00:00",
         "entry_timestamp": "2026-01-01T01:00:00"},
        {"id": 222, "serial_number": "0def", "issuer_name": "C=GR, O=HARICA",
         "common_name": "mail.example.gr",
         "name_value": "mail.example.gr\nwww.example.gr",
         "not_before": "2025-01-01T00:00:00",
         "not_after": "2027-01-01T00:00:00"},
    ]

    def test_details_separate_dns_emails_metadata_references(self):
        d = lookups.parse_crtsh_details(self.DATA)
        self.assertEqual(d["dns_names"], ["*.example.gr", "mail.example.gr",
                                          "www.example.gr"])
        self.assertEqual(d["wildcards"], ["*.example.gr"])
        self.assertEqual(d["emails"], ["admin@example.gr"])
        self.assertIn("https://example.gr/x", d["other_sans"])
        self.assertIn("192.0.2.1", d["other_sans"])
        self.assertNotIn("admin@example.gr", d["dns_names"])
        self.assertEqual(d["counts"]["certificates"], 2)
        self.assertEqual(d["validity"]["nearest_not_after"], "2026-04-01")
        self.assertEqual(d["validity"]["latest_not_after"], "2027-01-01")
        self.assertEqual(d["certificates"][0]["url"], "https://crt.sh/?id=111")
        self.assertEqual(d["certificates"][0]["serial_number"], "0abc")
        self.assertEqual(d["certificates"][0]["emails"], ["admin@example.gr"])

    def test_items_separated_and_tagged(self):
        items = lookups.parse_crtsh(self.DATA)
        labels = [i["label"] for i in items]
        self.assertTrue(any(l.startswith("DNS ονόματα") for l in labels))
        self.assertTrue(any(l.startswith("Email σε πιστοποιητικά")
                            for l in labels))
        self.assertTrue(any(l.startswith("Αναφορές πιστοποιητικών")
                            for l in labels))
        self.assertTrue(all(i["provider"] == "crt.sh" for i in items))
        self.assertTrue(all(i["provider_status"] == "success" for i in items))
        dns_item = items[0]
        self.assertNotIn("admin@example.gr", dns_item["value"])
        refs = next(i for i in items if "references" in i)
        self.assertEqual(refs["total"], 2)
        self.assertFalse(refs["truncated"])

    def test_empty_vs_malformed(self):
        self.assertEqual(lookups.parse_crtsh([])[0]["provider_status"],
                         "no-result")
        self.assertEqual(lookups.parse_crtsh({"error": "x"})[0]
                         ["provider_status"], "failed")


class WaybackTests(unittest.TestCase):
    def _run(self, handler):
        async def go():
            transport = httpx.MockTransport(handler)
            async with httpx.AsyncClient(transport=transport) as client:
                caveats = []
                with patch.object(lookups.modules, "allowed",
                                  return_value=True):
                    items = await lookups._wayback_items(
                        client, "example.com", caveats)
                return items, caveats
        return asyncio.run(go())

    def test_availability_ok_cdx_fails_is_partial(self):
        def handler(request):
            if "available" in str(request.url):
                return httpx.Response(200, json={"archived_snapshots": {
                    "closest": {"available": True,
                                "timestamp": "20260101000000",
                                "status": "200", "url": "https://x"}}})
            return httpx.Response(503, text="down")
        items, _ = self._run(handler)
        entry = lookups._items_status_entry("Wayback Machine", items,
                                            module="wayback")
        self.assertEqual(entry["status"], "partial")

    def test_both_empty_is_no_result(self):
        def handler(request):
            if "available" in str(request.url):
                return httpx.Response(200, json={"archived_snapshots": {}})
            return httpx.Response(200, json=[])
        items, _ = self._run(handler)
        entry = lookups._items_status_entry("Wayback Machine", items,
                                            module="wayback")
        self.assertEqual(entry["status"], "no-result")

    def test_skipped_when_no_items(self):
        entry = lookups._items_status_entry("Wayback Machine", [],
                                            module="wayback")
        self.assertEqual(entry["status"], "skipped")


class SocialConfigTests(unittest.TestCase):
    def test_config_counts_no_overlap_manual_status(self):
        config = lookups.social_platform_config("john.doe")
        self.assertEqual(config["counts"]["auto"], len(lookups.PLATFORMS))
        self.assertEqual(config["counts"]["manual"],
                         len(lookups.MANUAL_PROFILE_LINKS))
        self.assertEqual(config["counts"]["total"],
                         config["counts"]["auto"] + config["counts"]["manual"])
        auto_names = {x["name"].casefold() for x in config["auto"]}
        manual_names = {x["name"].casefold() for x in config["manual"]}
        self.assertFalse(auto_names & manual_names)
        self.assertTrue(all(x["provider_status"] == "manual"
                            for x in config["manual"]))
        self.assertTrue(all("john.doe" in x["url"]
                            for x in config["auto"]))

    def test_username_result_statuses_and_config(self):
        async def fake_check(client, name, url, reliable):
            status = "found" if name == "GitHub" else (
                "unknown" if name == "GitLab" else "not-found")
            return {"label": name, "value": status, "status": status,
                    "url": url}
        with patch.object(lookups, "_check_profile", side_effect=fake_check), \
             patch("app.deep.username_metadata_items",
                   new=AsyncMock(return_value=[])), \
             patch("app.social.social_metadata_items",
                   new=AsyncMock(return_value=([], []))), \
             patch.object(lookups, "_get_json",
                          new=AsyncMock(return_value={"name": "Test"})):
            result = asyncio.run(lookups.lookup_username("john.doe"))
        by_name = {x["name"]: x["status"]
                   for x in result["provider_status"]}
        # found + unknown + not-found across platforms = partial
        self.assertEqual(by_name["Αυτόματοι έλεγχοι πλατφορμών"], "partial")
        self.assertEqual(by_name["Χειροκίνητοι έλεγχοι πλατφορμών"], "manual")
        self.assertEqual(result["social_platforms"]["counts"]["found"], 1)
        self.assertEqual(result["social_platforms"]["counts"]["unknown"], 1)

    def test_social_metadata_failures_not_missing(self):
        class Resp:
            def __init__(self, status):
                self.status_code = status
                self.text = ""
            def json(self):
                return {}
        async def fake_get(url, **kw):
            return Resp(503 if "mastodon" in url else 404)
        caveats = []
        with patch("httpx.AsyncClient.get", side_effect=fake_get):
            items, _ = asyncio.run(
                social.social_metadata_items("john", caveats))
        by_provider = {i["provider"]: i["provider_status"] for i in items}
        self.assertEqual(by_provider["Mastodon API"], "unavailable")
        self.assertEqual(by_provider["Chess.com API"], "no-result")

    def test_email_social_bare_403_not_quota_or_auth(self):
        class Resp:
            def __init__(self, status, text=""):
                self.status_code = status
                self.text = text
            def json(self):
                return {}
        async def fake_get(url, **kw):
            return Resp(403, "forbidden")
        caveats = []
        with patch("httpx.AsyncClient.get", side_effect=fake_get):
            items, _, sources = asyncio.run(social.email_social_items(
                "person@example.com", "example.com", False, caveats))
        statuses = {i["provider"]: i["provider_status"] for i in items
                    if i.get("provider")}
        self.assertEqual(statuses["GitHub API"], "failed")
        self.assertEqual(statuses["Keybase API"], "failed")
        self.assertTrue(sources)


class DeepAndKeyedTests(unittest.TestCase):
    def test_username_metadata_all_providers_present(self):
        class Resp:
            def __init__(self, status, data=None):
                self.status_code = status
                self._data = data
                self.text = ""
            def json(self):
                return self._data
        async def fake_get(url, **kw):
            if "gitlab" in url:
                return Resp(200, [])
            if "keybase" in url:
                return Resp(500)
            return Resp(200, None)  # Hacker News missing user
        caveats = []
        with patch("httpx.AsyncClient.get", side_effect=fake_get):
            items = asyncio.run(
                deep.username_metadata_items("john", caveats))
        by_provider = {i["provider"]: i["provider_status"] for i in items}
        self.assertEqual(by_provider["GitLab API"], "no-result")
        self.assertEqual(by_provider["Keybase API"], "unavailable")
        self.assertEqual(by_provider["Hacker News API"], "no-result")

    def test_keyed_unknown_wording_evidence_based(self):
        bare = keyed_sources._unknown("Pulsedive", 403, body="forbidden")
        self.assertEqual(bare["provider_status"], "failed")
        self.assertNotIn("API key απορρίφθηκε", bare["value"])
        quota = keyed_sources._unknown("Pulsedive", 403,
                                       body="quota exceeded")
        self.assertEqual(quota["provider_status"], "quota-exceeded")
        auth = keyed_sources._unknown("Pulsedive", 401)
        self.assertEqual(auth["provider_status"], "authentication-error")

    def test_abstractapi_404_is_failed_not_no_result(self):
        async def fake_request(*a, **kw):
            return {"__status__": 404}, None
        with patch.object(keyed_sources.modules, "api_key",
                          return_value="k"), \
             patch.object(keyed_sources, "_request", side_effect=fake_request):
            items = asyncio.run(keyed_sources.abstractapi_phone_items(
                "+12025550123", "US"))
        self.assertEqual(items[0]["provider_status"], "failed")

    def test_otx_general_ok_passive_dns_fails_is_partial(self):
        calls = []
        async def fake_request(method, url, provider, module_id, **kw):
            calls.append(url)
            if url.endswith("/general"):
                return {"pulse_info": {"count": 0, "pulses": []}}, None
            return None, keyed_sources._unknown("AlienVault OTX", 503)
        with patch.object(keyed_sources.modules, "api_key",
                          return_value="k"), \
             patch.object(keyed_sources, "_request", side_effect=fake_request):
            items = asyncio.run(keyed_sources.otx_items(
                "domain", "example.com"))
        statuses = [i["provider_status"] for i in items]
        self.assertEqual(provider_status.aggregate_status(statuses),
                         "partial")

    def test_alchemy_partial_errors_tagged_partial(self):
        items = keyed_sources.parse_alchemy_tokens({
            "data": {"tokens": [], "error": {"partialErrors": [
                {"network": "eth-mainnet"}]}}})
        self.assertTrue(any(i.get("provider_status") == "partial"
                            for i in items))


class LocalCheckTests(unittest.TestCase):
    def test_iban_local_and_manual_not_answered(self):
        result = asyncio.run(
            lookups.lookup_iban("GR16 0110 1250 0000 0001 2300 695"))
        by_status = {x["status"] for x in result["provider_status"]}
        self.assertEqual(by_status, {"local", "manual"})
        local = next(x for x in result["provider_status"]
                     if x["status"] == "local")
        self.assertFalse(local["check"]["network_request"])
        self.assertFalse(local["check"]["provider_answered"])
        self.assertEqual(local["check"]["method"], "iban-mod97")
        counts = provider_status.status_counts(
            lookups._source_status(result))
        self.assertEqual(counts["answered"], 0)
        self.assertEqual(counts["local"], 1)
        self.assertEqual(counts["manual"], 1)

    def test_onion_local_metadata(self):
        result = asyncio.run(lookups.lookup_onion(
            "a" * 56 + ".onion"))
        self.assertEqual(result["provider_status"][0]["status"], "local")
        self.assertEqual(
            result["provider_status"][0]["check"]["method"],
            "onion-v3-checksum")

    def test_phone_local_and_manual(self):
        with patch.object(lookups.modules, "api_key", return_value=""):
            result = asyncio.run(lookups.lookup_phone("+1 202-555-0123"))
        statuses = {x["status"] for x in result["provider_status"]}
        self.assertEqual(statuses, {"local", "manual"})


if __name__ == "__main__":
    unittest.main()
