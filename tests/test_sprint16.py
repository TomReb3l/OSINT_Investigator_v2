"""v2.16.1: research-capability meter + setup wizard."""
import asyncio
import os
import re
import tempfile
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="osint-test16-"))
os.environ.setdefault("AUTH_ENABLED", "true")
os.environ["MONITORING_SCHEDULER"] = "false"

from fastapi.testclient import TestClient  # noqa: E402

from app import (auth, capability, db, guide, keyed_sources, main,  # noqa: E402
                 modules)

ROOT = Path(__file__).resolve().parent.parent
ADMIN_PW = "admin-password-123"


class Base(unittest.TestCase):
    def setUp(self):
        self._old = os.environ.get("DATA_DIR")
        self.tmp = tempfile.mkdtemp(prefix="osint-sprint16-")
        os.environ["DATA_DIR"] = self.tmp
        for env in ("VIRUSTOTAL_API_KEY", "ABUSEIPDB_API_KEY",
                    "URLSCAN_API_KEY", "SHODAN_API_KEY", "HIBP_API_KEY",
                    "SECURITYTRAILS_API_KEY", "OTX_API_KEY",
                    "PULSEDIVE_API_KEY", "SMTP_HOST"):
            os.environ.pop(env, None)
        db.init_db()
        main._rate.clear()
        auth.create_user("admin16", ADMIN_PW, "admin")
        auth.create_user("inv16", "inv-password-123", "investigator")

    def tearDown(self):
        if self._old is None:
            os.environ.pop("DATA_DIR", None)
        else:
            os.environ["DATA_DIR"] = self._old

    def login(self, username="admin16", password=ADMIN_PW):
        c = TestClient(main.app)
        r = c.post("/api/auth/login",
                   json={"username": username, "password": password})
        self.assertEqual(r.status_code, 200, r.text)
        return c


class ScoreTests(Base):
    def test_weights_sum_100_and_paid_is_bonus_only(self):
        self.assertEqual(sum(w for _, w, *_ in capability.CATEGORIES), 100)
        self.assertEqual(
            sum(w for _, w, *_ in capability.FREE_PROVIDERS), 30)
        full = capability.compute()
        self.assertEqual(full["max_without_paid"], 100)
        self.assertEqual(full["bonus_max"], 16)
        # Paid keys alone must not raise the core score.
        before = full["score"]
        modules.set_api_key("hibp", "paid-key-123456", "admin16")
        capability.record_key_test("hibp", True, "valid")
        after = capability.compute()
        self.assertEqual(after["score"], before)
        self.assertEqual(after["bonus_earned"], 3)

    def test_key_states_untested_tested_failed(self):
        modules.set_api_key("virustotal", "vt-key-12345678", "admin16")
        item = next(i for c in capability.compute()["categories"]
                    for i in c["items"] if i["id"] == "key_virustotal")
        self.assertAlmostEqual(item["earned"], 7 * 0.8)
        self.assertIn("αδοκίμαστο", item["detail_el"])
        capability.record_key_test("virustotal", True, "valid")
        item = next(i for c in capability.compute()["categories"]
                    for i in c["items"] if i["id"] == "key_virustotal")
        self.assertEqual(item["earned"], 7)
        self.assertTrue(item["done"])
        capability.record_key_test("virustotal", False, "invalid")
        item = next(i for c in capability.compute()["categories"]
                    for i in c["items"] if i["id"] == "key_virustotal")
        self.assertAlmostEqual(item["earned"], 7 * 0.4)

    def test_no_key_values_exposed(self):
        modules.set_api_key("shodan", "secret-shodan-key-9999", "admin16")
        blob = str(capability.compute()) + str(capability.wizard_steps())
        self.assertNotIn("secret-shodan-key-9999", blob)
        # v2.31.14 wizard table shows only the masked …last4, never more
        self.assertIn("…9999", blob)
        self.assertNotIn("key-9999", blob)

    def test_full_configuration_reaches_100_without_paid(self):
        for provider, *_ in capability.FREE_PROVIDERS:
            modules.set_api_key(provider, f"{provider}-key-123456",
                                "admin16")
            capability.record_key_test(provider, True, "valid")
        capability.wizard_action("enable_modules", "admin16")
        capability.wizard_action("enable_monitoring", "admin16")
        capability.wizard_action("set_2fa_all", "admin16")
        capability.wizard_action("schedule_backup", "admin16")
        capability.wizard_action("enable_retention", "admin16")
        # SMTP + backup passphrase + password policy + admin 2FA enrolled
        from app import backup as backup_mod, monitoring
        monitoring.set_smtp(
            {"enabled": True, "host": "smtp.example.com", "port": 587,
             "username": "u", "from_addr": "a@example.com",
             "to_addr": "b@example.com", "use_tls": True,
             "app_url": ""}, "smtp-pass-123", "admin16")
        backup_mod.set_settings(
            {"enabled": True, "passphrase": "long-passphrase-123"},
            "admin16")
        backup_mod.create_backup(passphrase="long-passphrase-123",
                                 actor="admin16")
        modules.set_setting("password_policy",
                            {"min_length": 12, "expiry_days": 0},
                            "admin16")
        with db.connect() as conn:
            conn.execute("UPDATE users SET totp_enabled=1 "
                         "WHERE username='admin16'")
        full = capability.compute()
        missing = [i["id"] for c in full["categories"] for i in c["items"]
                   if not i["done"]]
        # Capture engine/browser depend on the host; everything else
        # must be completable without paying.
        self.assertTrue(
            set(missing) <= {"capture_engine", "capture_browser"},
            f"unexpected missing: {missing} score={full['score']}")
        if not missing:
            self.assertEqual(full["score"], 100)


class WizardApiTests(Base):
    def test_permissions_admin_vs_investigator(self):
        admin = self.login()
        r = admin.get("/api/capability")
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.json()["can_edit"])
        self.assertIn("categories", r.json())
        self.assertIn("items", r.json()["categories"][0])

        inv = self.login("inv16", "inv-password-123")
        r = inv.get("/api/capability")
        self.assertEqual(r.status_code, 200)
        self.assertFalse(r.json()["can_edit"])
        self.assertNotIn("items", r.json()["categories"][0])
        self.assertNotIn("next_steps", r.json())
        for method, path, body in (
                ("GET", "/api/settings/capability-wizard", None),
                ("POST", "/api/settings/capability-wizard/skip",
                 {"step_id": "key_shodan", "mode": "skip"}),
                ("POST", "/api/settings/capability-wizard/reset", None),
                ("POST", "/api/settings/capability-wizard/action",
                 {"action": "enable_modules"}),
                ("POST",
                 "/api/settings/capability-wizard/api-key/shodan",
                 {"key": "whatever-123456"})):
            r = inv.request(method, path, json=body)
            self.assertEqual(r.status_code, 403, (path, r.text))

    def test_wizard_order_free_keys_first_and_skip_memory(self):
        admin = self.login()
        wiz = admin.get("/api/settings/capability-wizard").json()
        first_keys = [s["provider"] for s in wiz["steps"]
                      if s.get("provider")][:6]
        self.assertEqual(first_keys, ["virustotal", "abuseipdb",
                                      "urlscan", "shodan", "otx",
                                      "pulsedive"])
        self.assertTrue(all(s["signup_url"].startswith("https://")
                            for s in wiz["steps"] if s.get("provider")))
        r = admin.post("/api/settings/capability-wizard/skip",
                       json={"step_id": "key_virustotal", "mode": "later"})
        self.assertEqual(r.status_code, 200)
        step = next(s for s in r.json()["steps"]
                    if s["step_id"] == "key_virustotal")
        self.assertTrue(step["later"])
        # Memory survives a fresh read.
        wiz = admin.get("/api/settings/capability-wizard").json()
        self.assertIn("key_virustotal", wiz["later"])
        r = admin.post("/api/settings/capability-wizard/reset")
        self.assertEqual(r.json()["later"], [])
        self.assertEqual(r.json()["skipped"], [])

    def test_wizard_api_key_mock_valid_invalid_unreachable(self):
        admin = self.login()

        async def fake_valid(provider, key):
            return {"ok": True, "status": "valid",
                    "message": "Το API key έγινε δεκτό από τον πάροχο."}

        async def fake_invalid(provider, key):
            return {"ok": False, "status": "invalid",
                    "message": "Το API key απορρίφθηκε (HTTP 401)."}

        async def fake_down(provider, key):
            return {"ok": False, "status": "unreachable",
                    "message": "Άγνωστο — ο πάροχος δεν απάντησε."}

        with mock.patch.object(keyed_sources, "test_provider_key",
                               fake_invalid):
            r = admin.post(
                "/api/settings/capability-wizard/api-key/shodan",
                json={"key": "bad-key-123456"})
        self.assertEqual(r.status_code, 200)
        self.assertFalse(r.json()["saved"])
        self.assertFalse(modules.key_status("shodan")["configured"])

        with mock.patch.object(keyed_sources, "test_provider_key",
                               fake_valid):
            r = admin.post(
                "/api/settings/capability-wizard/api-key/virustotal",
                json={"key": "good-key-123456"})
        self.assertTrue(r.json()["saved"])
        self.assertTrue(modules.key_status("virustotal")["configured"])
        self.assertTrue(capability.key_tests()["virustotal"]["ok"])
        self.assertNotIn("good-key-123456", r.text)

        with mock.patch.object(keyed_sources, "test_provider_key",
                               fake_down):
            r = admin.post(
                "/api/settings/capability-wizard/api-key/urlscan",
                json={"key": "maybe-key-123456"})
        self.assertTrue(r.json()["saved"])  # stored untested, honest
        self.assertFalse(capability.key_tests()["urlscan"]["ok"])

    def test_wizard_actions_apply(self):
        admin = self.login()
        r = admin.post("/api/settings/capability-wizard/action",
                       json={"action": "enable_monitoring"})
        self.assertEqual(r.status_code, 200)
        from app import monitoring
        self.assertTrue(monitoring.get_settings()["enabled"])
        self.assertLessEqual(monitoring.get_settings()["interval_hours"], 6)
        r = admin.post("/api/settings/capability-wizard/action",
                       json={"action": "bogus"})
        self.assertEqual(r.status_code, 400)

    def test_health_version(self):
        c = self.login()
        self.assertEqual(c.get("/api/health").json()["version"], "2.31.14")


class FrontendGuideTests(Base):
    def test_frontend_markers_and_i18n_parity(self):
        js = (ROOT / "static" / "app.js").read_text(encoding="utf-8")
        html = (ROOT / "static" / "index.html").read_text(encoding="utf-8")
        for marker in ("capabilitycard", "capabilitybox",
                       "capabilitywizard", "loadCapabilityCard",
                       "loadCapabilityWizard", "cap_key_save",
                       "/api/capability",
                       "/api/settings/capability-wizard"):
            self.assertIn(marker, js + html)
        # i18n parity for capability keys
        el = set(re.findall(r"^\s+(cap_\w+|settings_tab_capability):",
                            js, re.M))
        self.assertGreaterEqual(len(el), 20)
        for key in el:
            self.assertEqual(js.count(f"{key}:"), 2, key)

    def test_guide_section_parity(self):
        el = guide.guide_view("el")
        en = guide.guide_view("en")
        self.assertEqual(el["version"], "2.31.14")
        self.assertEqual([s["id"] for s in el["sections"]],
                         [s["id"] for s in en["sections"]])
        self.assertIn("capability", [s["id"] for s in el["sections"]])
        for a, b in zip(el["sections"], en["sections"]):
            self.assertEqual([x["type"] for x in a["blocks"]],
                             [x["type"] for x in b["blocks"]], a["id"])


if __name__ == "__main__":
    unittest.main()
