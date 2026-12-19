"""Sprint 8 v2.8.0: modules, scan profiles, API keys, keyed sources."""
import asyncio
import json
import os
import tempfile
import unittest
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="osint-test8-"))
os.environ.setdefault("AUTH_ENABLED", "true")
for _env in ("SHODAN_API_KEY", "VIRUSTOTAL_API_KEY", "HIBP_API_KEY",
             "URLSCAN_API_KEY", "ABUSEIPDB_API_KEY", "SECURITYTRAILS_API_KEY",
             "SETTINGS_SECRET"):
    os.environ.pop(_env, None)

from fastapi.testclient import TestClient  # noqa: E402

from app import auth, db, keyed_sources, lookups, main, modules, reports  # noqa: E402

DUMMY_KEY = "dummy-test-key-1234567890abcd"


class Sprint8Base(unittest.TestCase):
    def setUp(self):
        self._old_data_dir = os.environ.get("DATA_DIR")
        self.tmp = tempfile.mkdtemp(prefix="osint-sprint8-")
        os.environ["DATA_DIR"] = self.tmp
        db.init_db()
        auth.create_user("admin8", "admin-password-123", "admin")
        auth.create_user("inv8", "inv-password-123", "investigator")

    def tearDown(self):
        if self._old_data_dir is None:
            os.environ.pop("DATA_DIR", None)
        else:
            os.environ["DATA_DIR"] = self._old_data_dir

    def client(self, username, password):
        c = TestClient(main.app)
        r = c.post("/api/auth/login",
                   json={"username": username, "password": password})
        self.assertEqual(r.status_code, 200, r.text)
        return c


class ModuleRegistryTests(Sprint8Base):
    def test_registry_shape_and_localized_view(self):
        self.assertGreaterEqual(len(modules.MODULES), 25)
        for m in modules.MODULES:
            for field in ("id", "name_el", "name_en", "description_el",
                          "description_en", "types", "category", "mode",
                          "timeout", "fast", "requires_key", "key_optional",
                          "default_enabled"):
                self.assertIn(field, m, m["id"])
            self.assertIn(m["mode"], ("passive", "active"))
        view_en = modules.registry_view("en")
        shodan = next(m for m in view_en["modules"]
                      if m["id"] == "shodan_api")
        self.assertEqual(shodan["requires_key"], "shodan")
        self.assertTrue(shodan["enabled"])
        profiles = view_en["profiles"]
        self.assertEqual([p["id"] for p in profiles],
                         ["fast", "full", "passive"])

    def test_admin_disable_investigator_readonly_and_badge(self):
        admin = self.client("admin8", "admin-password-123")
        inv = self.client("inv8", "inv-password-123")
        r = inv.get("/api/settings/modules")
        self.assertEqual(r.status_code, 200)
        self.assertFalse(r.json()["can_edit"])
        r = inv.put("/api/settings/modules/dork_packs",
                    json={"enabled": False})
        self.assertEqual(r.status_code, 403)
        r = inv.get("/api/settings/api-keys")
        self.assertEqual(r.status_code, 403)
        r = admin.put("/api/settings/modules/dork_packs",
                      json={"enabled": False})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertFalse(r.json()["enabled"])
        # Disabled module is skipped honestly, not an error.
        result = asyncio.run(lookups.investigate(
            "GR1601101250000000012300695", "iban"))
        skipped = {m["id"]: m["reason"]
                   for m in result["scan"]["modules_skipped"]}
        self.assertEqual(skipped.get("dork_packs"), "disabled")
        badges = {(b["name"], b["status"]) for b in result["source_status"]}
        self.assertIn(("Dork packs", "disabled"), badges)
        self.assertFalse(any("Dork packs" in s["title"]
                             for s in result["sections"]))
        with db.connect() as conn:
            actions = [row[0] for row in conn.execute(
                "SELECT action FROM audit_log").fetchall()]
        self.assertIn("module_disabled", actions)

    def test_passive_profile_skips_active_modules(self):
        ctx = modules.begin_scan("passive", "username")
        self.assertFalse(modules.allowed("username_probes"))
        self.assertFalse(modules.allowed("profile_apis"))
        self.assertEqual(ctx.skipped["username_probes"], "profile_passive")
        ctx = modules.begin_scan("passive", "url")
        self.assertFalse(modules.allowed("url_fetch"))
        self.assertFalse(modules.allowed("capture"))
        ctx = modules.begin_scan("passive", "domain")
        self.assertFalse(modules.allowed("domain_active"))
        self.assertTrue(modules.allowed("dns"))
        # Integration: passive username run makes no platform probes.
        result = asyncio.run(lookups.investigate(
            "someuser123", "username", profile="passive"))
        skipped = {m["id"]: m["reason"]
                   for m in result["scan"]["modules_skipped"]}
        self.assertEqual(skipped.get("username_probes"), "profile_passive")
        self.assertEqual(result["scan"]["profile"], "passive")

    def test_fast_profile_skips_and_shorter_timeouts(self):
        ctx = modules.begin_scan("fast", "domain")
        self.assertFalse(modules.allowed("wayback"))
        self.assertEqual(ctx.skipped["wayback"], "profile_fast")
        full_timeout = modules.MODULE_BY_ID["dns"]["timeout"]
        self.assertLess(modules.timeout_for("dns"), full_timeout)
        modules.begin_scan("full", "domain")
        self.assertEqual(modules.timeout_for("dns"), full_timeout)


class ApiKeyTests(Sprint8Base):
    def test_encryption_masking_and_no_leak(self):
        admin = self.client("admin8", "admin-password-123")
        r = admin.put("/api/settings/api-keys/virustotal",
                      json={"key": DUMMY_KEY})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertNotIn(DUMMY_KEY, r.text)
        self.assertTrue(r.json()["masked"].endswith(DUMMY_KEY[-4:]))
        r = admin.get("/api/settings/api-keys")
        self.assertNotIn(DUMMY_KEY, r.text)
        with db.connect() as conn:
            row = conn.execute(
                "SELECT ciphertext FROM api_keys WHERE provider='virustotal'"
            ).fetchone()
            audit_text = " ".join(
                str(tuple(x)) for x in conn.execute(
                    "SELECT actor, action, details FROM audit_log").fetchall())
        self.assertNotIn(DUMMY_KEY, row[0])
        self.assertNotIn(DUMMY_KEY, audit_text)
        self.assertIn("api_key_set", audit_text)
        self.assertEqual(modules.api_key("virustotal"), DUMMY_KEY)
        # Stored investigation + report contain scan metadata, never key.
        result = asyncio.run(lookups.investigate(
            "GR1601101250000000012300695", "iban"))
        self.assertNotIn(DUMMY_KEY, json.dumps(result))
        inv = {"id": 1, "type": "iban", "target": result["target"],
               "created_at": "2026-12-19T00:00:00Z", "created_by": "admin8",
               "confidence": "ανεπιβεβαίωτο", "sha256": "x" * 64,
               "sources": result["sources"], "result": result}
        case = {"title": "T", "reference": "", "status": "ανοικτή",
                "created_at": "2026-12-19T00:00:00Z", "created_by": "admin8",
                "legal_basis": "", "description": ""}
        txt = reports.report_txt(case, [inv], [], [])
        self.assertNotIn(DUMMY_KEY, txt)
        self.assertIn("Προφίλ σάρωσης", txt)
        # Delete.
        r = admin.delete("/api/settings/api-keys/virustotal")
        self.assertEqual(r.status_code, 200)
        self.assertFalse(r.json()["configured"])
        self.assertEqual(modules.api_key("virustotal"), "")

    def test_requires_key_item_without_key(self):
        modules.begin_scan("full", "domain")
        items = asyncio.run(lookups._run_keyed(
            "virustotal", "VirusTotal",
            lambda: keyed_sources.virustotal_items("domain", "example.com")))
        self.assertEqual(len(items), 1)
        self.assertIn("Απαιτείται API key", items[0]["value"])
        skipped = modules.current().skipped
        self.assertEqual(skipped.get("virustotal"), "requires_key")


class KeyedSourceTests(Sprint8Base):
    def test_parsers(self):
        items = keyed_sources.parse_shodan_host({
            "ports": [22, 443], "hostnames": ["a.example.gr"],
            "org": "Example ISP", "vulns": {"CVE-2024-0001": {}},
            "data": [{"port": 443, "transport": "tcp",
                      "product": "nginx", "version": "1.25"}]})
        text = " ".join(i["value"] for i in items)
        self.assertIn("22, 443", text)
        self.assertIn("CVE-2024-0001", text)
        self.assertIn("nginx", text)
        vt = keyed_sources.parse_virustotal({"data": {"attributes": {
            "last_analysis_stats": {"malicious": 2, "harmless": 60},
            "reputation": -5}}})
        self.assertIn("malicious: 2", vt[0]["value"])
        hibp = keyed_sources.parse_hibp(
            [{"Name": "ExampleBreach", "BreachDate": "2020-01-01"}])
        self.assertIn("ExampleBreach", hibp[0]["label"])
        self.assertNotIn("password", json.dumps(hibp).lower())
        abuse = keyed_sources.parse_abuseipdb({"data": {
            "abuseConfidenceScore": 87, "totalReports": 12}})
        self.assertEqual(abuse[0]["value"], "87/100")
        st = keyed_sources.parse_securitytrails(
            {"subdomains": ["www", "mail"]})
        self.assertIn("www", st[0]["value"])

    def test_429_is_unknown_never_not_found(self):
        modules.set_api_key("virustotal", DUMMY_KEY, "admin8")
        modules.begin_scan("full", "domain")

        class FakeResponse:
            status_code = 429
            content = b"{}"

            def json(self):
                return {}

        class FakeClient:
            def __init__(self, *a, **kw):
                pass

            async def __aenter__(self):
                return self

            async def __aexit__(self, *a):
                return False

            async def request(self, *a, **kw):
                return FakeResponse()

        with mock.patch.object(keyed_sources.httpx, "AsyncClient",
                               FakeClient):
            items = asyncio.run(keyed_sources.virustotal_items(
                "domain", "example.com"))
        self.assertEqual(items[0]["status"], "unknown")
        self.assertIn("429", items[0]["value"])
        self.assertIn("δεν είναι «δεν βρέθηκε»", items[0]["value"])
        self.assertNotIn(DUMMY_KEY, json.dumps(items))

    def test_crtsh_parser_issuers_expiry_wildcards(self):
        items = lookups.parse_crtsh([
            {"name_value": "www.example.gr\n*.example.gr",
             "issuer_name": "C=US, O=Let's Encrypt, CN=R3",
             "not_before": "2026-01-01T00:00:00",
             "not_after": "2026-04-01T00:00:00"},
            {"name_value": "mail.example.gr",
             "issuer_name": "C=GR, O=HARICA",
             "not_before": "2025-01-01T00:00:00",
             "not_after": "2027-01-01T00:00:00"},
        ])
        text = json.dumps(items, ensure_ascii=False)
        self.assertIn("www.example.gr", text)
        self.assertIn("*.example.gr", text)
        self.assertIn("Let's Encrypt", text)
        self.assertIn("2027-01-01", text)
        self.assertIn("Πλήθος εγγραφών CT", text)

    def test_dork_and_darkweb_links_no_onion(self):
        links = modules.dork_links("example.gr", "domain")
        urls = " ".join(l["url"] for l in links)
        self.assertIn("google.com/search", urls)
        self.assertIn("bing.com/search", urls)
        self.assertIn("yandex.com/search", urls)
        dark = modules.darkweb_links("example.gr")
        self.assertIn("ahmia.fi", dark[0]["url"])
        self.assertNotIn(".onion", dark[0]["url"].split("?")[0])


if __name__ == "__main__":
    unittest.main()
