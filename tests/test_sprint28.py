"""v2.31.15: clear API-key status table (settings + wizard).

Dummy keys only; no provider is contacted.
"""
import json
import os
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="osint-test28-"))
os.environ.setdefault("AUTH_ENABLED", "true")
os.environ["MONITORING_SCHEDULER"] = "false"

from fastapi.testclient import TestClient  # noqa: E402

from app import auth, capability, db, guide, main, modules  # noqa: E402
from app.paths import VERSION  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
JS = (ROOT / "static/app.js").read_text(encoding="utf-8")
CSS = (ROOT / "static/styles.css").read_text(encoding="utf-8")
HTML = (ROOT / "static/index.html").read_text(encoding="utf-8")


class Base(unittest.TestCase):
    def setUp(self):
        self._old = os.environ.get("DATA_DIR")
        self.tmp = tempfile.mkdtemp(prefix="osint-sprint28-")
        os.environ["DATA_DIR"] = self.tmp
        for meta in modules.PROVIDERS.values():
            os.environ.pop(meta["env"], None)
        db.init_db()
        main._rate.clear()
        auth.create_user("admin28", "admin-password-123", "admin")

    def tearDown(self):
        if self._old is None:
            os.environ.pop("DATA_DIR", None)
        else:
            os.environ["DATA_DIR"] = self._old

    def login(self):
        c = TestClient(main.app)
        r = c.post("/api/auth/login",
                   json={"username": "admin28",
                         "password": "admin-password-123"})
        self.assertEqual(r.status_code, 200, r.text)
        return c


class OverviewTest(Base):
    def test_states_categories_summary_and_no_leak(self):
        modules.set_api_key("virustotal", "vt-dummy-secret-1111", "admin28")
        capability.record_key_test("virustotal", True, "valid")
        modules.set_api_key("zerion", "zerion-dummy-secret-2222", "admin28")
        modules.set_api_key("hibp", "hibp-dummy-secret-3333", "admin28")
        capability.record_key_test("hibp", False, "invalid")

        ov = capability.key_status_overview()
        rows = {r["id"]: r for r in ov["providers"]}
        self.assertEqual(len(rows), len(modules.PROVIDERS))
        self.assertEqual(rows["virustotal"]["state"], "tested")
        self.assertEqual(rows["virustotal"]["category"], "free")
        self.assertEqual(rows["virustotal"]["masked"], "…1111")
        self.assertTrue(rows["virustotal"]["last_test"]["ok"])
        self.assertTrue(rows["virustotal"]["last_test"]["at"])
        # key present, never tested -> warning state
        self.assertEqual(rows["zerion"]["state"], "untested")
        self.assertEqual(rows["zerion"]["category"], "bonus")
        self.assertIsNone(rows["zerion"]["last_test"])
        # key present, last test failed -> still no successful test
        self.assertEqual(rows["hibp"]["state"], "untested")
        self.assertEqual(rows["hibp"]["category"], "paid")
        self.assertFalse(rows["hibp"]["last_test"]["ok"])
        # no key at all
        self.assertEqual(rows["shodan"]["state"], "missing")
        self.assertEqual(rows["shodan"]["masked"], "")
        for row in rows.values():
            self.assertTrue(row["signup_url"].startswith("https://"))
            self.assertIn("usage", row)
            self.assertIn("limits_el", row)
        self.assertEqual(ov["summary"]["free"],
                         {"configured": 1, "tested": 1, "untested": 0,
                          "missing": 5, "total": 6})
        self.assertEqual(ov["summary"]["bonus"]["total"], 5)
        self.assertEqual(ov["summary"]["bonus"]["configured"], 1)
        self.assertEqual(ov["summary"]["paid"],
                         {"configured": 1, "tested": 0, "untested": 1,
                          "missing": 1, "total": 2})
        blob = json.dumps(ov)
        for secret in ("vt-dummy-secret-1111", "zerion-dummy-secret-2222",
                       "hibp-dummy-secret-3333"):
            self.assertNotIn(secret, blob)

    def test_settings_and_wizard_endpoints_carry_overview(self):
        modules.set_api_key("otx", "otx-dummy-secret-4444", "admin28")
        c = self.login()
        r = c.get("/api/settings/api-keys")
        self.assertEqual(r.status_code, 200, r.text)
        data = r.json()
        self.assertEqual(data["summary"]["free"]["configured"], 1)
        self.assertEqual(data["summary"]["free"]["total"], 6)
        self.assertNotIn("otx-dummy-secret-4444", r.text)
        self.assertIn("…4444", r.text)

        r = c.get("/api/settings/capability-wizard")
        self.assertEqual(r.status_code, 200, r.text)
        ov = r.json()["api_key_overview"]
        self.assertEqual(ov["summary"]["all"]["total"],
                         len(modules.PROVIDERS))
        self.assertNotIn("otx-dummy-secret-4444", r.text)


class UiTest(unittest.TestCase):
    def test_table_filters_search_and_i18n(self):
        for token in ("apiKeyOverviewHtml", "bindApiKeyOverview",
                      "data-apikey-filter=\"all\"",
                      "data-apikey-filter=\"with\"",
                      "data-apikey-filter=\"without\"",
                      "data-apikey-search", "data-apikey-row",
                      "apikey_state_tested", "apikey_state_untested",
                      "apikey_state_missing", "apikey_summary_free",
                      "apikey_summary_bonus", "apikey_summary_paid",
                      "Ποια site έχουν API key;",
                      "Which sites have an API key?",
                      "✅ Έχει key", "⚠️ Έχει key", "❌ Δεν έχει key",
                      "apiKeyOverviewHtml(capWizard.api_key_overview"):
            self.assertIn(token, JS)
        self.assertIn(".apikey-card", CSS)
        self.assertIn("@media (max-width: 640px)", CSS)
        self.assertIn("grid-template-columns: minmax(0, 1fr);", CSS)

    def test_version_and_docs(self):
        self.assertEqual(VERSION, "2.31.20")
        self.assertIn("v2.31.20", str(guide.guide_view("el")))
        self.assertIn("v2.31.20", str(guide.guide_view("en")))
        self.assertIn("Version 2.31.20",
                      (ROOT / "README.md").read_text(encoding="utf-8"))
        self.assertIn("## 2.31.20",
                      (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"))
        self.assertIn("/static/styles.css?v=2.31.20", HTML)
        self.assertIn("/static/app.js?v=2.31.20", HTML)


if __name__ == "__main__":
    unittest.main()
