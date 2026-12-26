"""v2.31.15 full DEMO retest fixes."""
import asyncio
import ipaddress
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="osint-test3111-"))
os.environ["MONITORING_SCHEDULER"] = "false"

from fastapi.testclient import TestClient  # noqa: E402

from app import auth, db, guide, keyed_sources, lookups, main  # noqa: E402
from app.paths import VERSION  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
JS = (ROOT / "static" / "app.js").read_text(encoding="utf-8")
HTML = (ROOT / "static" / "index.html").read_text(encoding="utf-8")
CSS = (ROOT / "static" / "styles.css").read_text(encoding="utf-8")


class FullDemo3111(unittest.TestCase):
    def test_version_and_guide(self):
        self.assertEqual(VERSION, "2.31.24")
        for lang in ("el", "en"):
            self.assertIn("v2.31.24", str(guide.guide_view(lang)))

    def test_demo_notifications_shape(self):
        old = os.environ.get("DATA_DIR")
        os.environ["DATA_DIR"] = tempfile.mkdtemp(prefix="osint-s3111-")
        db.init_db()
        main._rate.clear()
        auth.create_user("demo3111", "demo-password-123", "investigator",
                         is_demo=True)
        c = TestClient(main.app)
        r = c.post("/api/auth/login", json={
            "username": "demo3111", "password": "demo-password-123"})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(c.get("/api/notifications").json(), {
            "notifications": [], "unread": 0, "demo_ephemeral": True})
        self.assertIn("Array.isArray(data && data.notifications)", JS)
        if old is None:
            os.environ.pop("DATA_DIR", None)
        else:
            os.environ["DATA_DIR"] = old

    def test_recent_activity_banner_explicit(self):
        for token in ("demo_recent_empty", "demo_activity_empty",
                      "demo-empty-state", "renderDemoBanner",
                      "banner.demo-banner", "overflow-wrap:anywhere"):
            self.assertIn(token, JS + CSS)
        self.assertNotIn('[data-view-btn="recent"], [data-view-btn="cases"]', JS)

    def test_special_ip_ranges(self):
        cases = {
            "192.0.2.1": "TEST-NET-1",
            "198.51.100.1": "TEST-NET-2",
            "203.0.113.1": "TEST-NET-3",
            "10.0.0.1": "RFC1918",
            "172.16.0.1": "RFC1918",
            "192.168.0.1": "RFC1918",
            "100.64.0.1": "CGNAT",
            "198.18.0.1": "benchmarking",
            "127.0.0.1": "loopback",
            "169.254.0.1": "link-local",
            "224.0.0.1": "multicast",
            "240.0.0.1": "δεσμευμένη",
            "2001:db8::1": "τεκμηρίωσης",
            "fd00::1": "ULA",
        }
        for raw, needle in cases.items():
            label = lookups.classify_special_ip(ipaddress.ip_address(raw))
            self.assertIn(needle, label, raw)
        self.assertIsNone(
            lookups.classify_special_ip(ipaddress.ip_address("8.8.8.8")))
        result = asyncio.run(lookups.lookup_ip("192.0.2.1"))
        self.assertIn("TEST-NET-1", result["summary"])
        self.assertNotIn("RFC1918", result["summary"])

    def test_stale_results_and_reverse_sample(self):
        for token in ('clearAllStaleResults()',
                      '"fileresult", "imageresult"',
                      "clearToasts(); clearAllStaleResults();",
                      'runBtn.disabled = !hasFile || imageState.running',
                      'rphoto_sample_ready',
                      'runBtn.disabled = !hasFile || imageState.running'):
            self.assertIn(token, JS)

    def test_synthetic_placeholders_btc_phone(self):
        self.assertNotIn("ΠΑΠΑΔΟΠΟΥΛΟΣ ή Γιώργος Παπαδόπουλος", JS)
        self.assertNotIn("Papadopoulos or Giorgos Papadopoulos", JS)
        self.assertIn("ΔΕΙΓΜΑ", JS)
        self.assertIn("1111111111111111111114oLvT2", JS)
        self.assertNotIn("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", JS)
        self.assertIn("+1 202-555-0123 (DEMO)", HTML)
        self.assertNotIn("6900000000 (DEMO)", HTML)
        with patch.object(lookups.httpx, "AsyncClient",
                          side_effect=AssertionError("external call")):
            result = asyncio.run(lookups.lookup_wallet(
                "1111111111111111111114oLvT2"))
        self.assertIn("burn/inert", result["summary"])
        self.assertIn("δεν είναι genesis", str(result))

    def test_capability_loading_and_redacted_checkbox(self):
        self.assertGreaterEqual(JS.count('class="cap-loading"'), 2)
        self.assertIn('aria-busy", "true"', JS)
        self.assertIn("cap_loading", JS)
        self.assertIn("export-protection", JS)
        self.assertIn('.export-protection-option input[type="radio"]', CSS)
        self.assertIn("width:20px!important", CSS)

    def test_abstract_invalid_synthetic_caveat(self):
        items = keyed_sources.parse_abstractapi_phone(
            {"phone_validation": {"is_valid": False}},
            "intelligence", "+12025550123")
        self.assertTrue(any("συνθετικός αριθμός DEMO" in i["label"]
                            for i in items))
        real = keyed_sources.parse_abstractapi_phone(
            {"phone_validation": {"is_valid": False}},
            "intelligence", "+306971234567")
        self.assertFalse(any("συνθετικός" in i["label"] for i in real))


if __name__ == "__main__":
    unittest.main()
