"""v2.20.1: AbstractAPI Phone Intelligence vs Phone Validation.

Separate keys/endpoints per product (official docs 2026-12-23).
Mocks only — no real key or number is ever sent.
"""
import asyncio
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="osint-test201-"))
os.environ.setdefault("AUTH_ENABLED", "true")
os.environ["MONITORING_SCHEDULER"] = "false"

from app import auth, db, guide, i18n, keyed_sources, modules  # noqa: E402
from app.paths import VERSION  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
FAKE = "+306971234567"


class FakeResponse:
    def __init__(self, status, body=None):
        self.status_code = status
        self._body = body or {}
        self.headers = {}
        self.content = b"{}"

    def json(self):
        return self._body


def fake_client(responses, calls):
    """responses: {host_substring: FakeResponse}"""
    class FakeAsyncClient:
        def __init__(self, *a, **kw):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def request(self, method, url, **kw):
            calls.append((method, url, kw))
            for host, resp in responses.items():
                if host in url:
                    return resp
            raise AssertionError(f"unexpected url {url}")

    return FakeAsyncClient


INTEL_BODY = {
    "phone_number": "306971234567",
    "phone_validation": {"is_valid": True, "line_status": "active",
                         "is_voip": False, "minimum_age": 900},
    "phone_carrier": {"name": "Vodafone Greece", "line_type": "mobile",
                      "mcc": 202, "mnc": 5},
    "phone_location": {"country_name": "Greece", "country_code": "GR",
                       "city": "Athens", "region": "Attica"},
    "phone_registration": {"name": "Secret Owner", "type": "consumer"},
    "phone_messaging": {"sms_email": "306971234567@sms.example.com"},
    "phone_risk": {"risk_level": "low", "is_disposable": False,
                   "is_abuse_detected": False},
    "phone_breaches": {"total_breaches": 2,
                       "breached_domains": [{"domain": "leak.example"}]},
}
VALID_BODY = {
    "phone": "306971234567", "valid": True, "type": "Mobile",
    "carrier": "Cosmote", "country": {"code": "GR", "name": "Greece"},
    "location": "Athens", "name": "Secret Owner",
    "email": "owner@example.com",
}


class Base(unittest.TestCase):
    def setUp(self):
        self._old = os.environ.get("DATA_DIR")
        self.tmp = tempfile.mkdtemp(prefix="osint-sprint201-")
        os.environ["DATA_DIR"] = self.tmp
        os.environ.pop("ABSTRACTAPI_PHONE_API_KEY", None)
        db.init_db()
        auth.create_user("admin201", "admin-password-123", "admin")
        modules.begin_scan("full", "phone")

    def tearDown(self):
        if self._old is None:
            os.environ.pop("DATA_DIR", None)
        else:
            os.environ["DATA_DIR"] = self._old


class ParserTests(Base):
    def test_intelligence_parser_whitelist(self):
        items = keyed_sources.parse_abstractapi_phone(INTEL_BODY,
                                                      "intelligence")
        blob = " ".join(i["label"] + i["value"] for i in items)
        self.assertIn("Phone Intelligence", blob)
        self.assertIn("πάροχος (όπως αναφέρεται)", blob)
        self.assertIn("όχι εγγύηση τρέχοντος", blob)
        self.assertIn("mobile", blob)
        self.assertIn("active", blob)
        self.assertNotIn("Secret Owner", blob)
        self.assertNotIn("sms.example.com", blob)
        self.assertNotIn("leak.example", blob)
        self.assertEqual(keyed_sources.reported_carrier(items),
                         "Vodafone Greece")

    def test_validation_parser_whitelist(self):
        items = keyed_sources.parse_abstractapi_phone(VALID_BODY,
                                                      "validation")
        blob = " ".join(i["label"] + i["value"] for i in items)
        self.assertIn("Phone Validation", blob)
        self.assertIn("Cosmote", blob)
        self.assertNotIn("Secret Owner", blob)
        self.assertNotIn("owner@example.com", blob)


class ProductSelectionTests(Base):
    def test_default_product_intelligence_one_call(self):
        self.assertEqual(modules.abstractapi_product(), "intelligence")
        modules.set_api_key("abstractapi", "abs-intel-key-1111", "admin201")
        modules.begin_scan("full", "phone")
        calls = []

        async def fake_request(method, url, provider, module_id, **kw):
            calls.append((url, kw))
            return INTEL_BODY, None

        with mock.patch.object(keyed_sources, "_request", fake_request):
            items = asyncio.run(
                keyed_sources.abstractapi_phone_items(FAKE, "GR"))
        self.assertEqual(len(calls), 1)  # never both endpoints
        url, kw = calls[0]
        self.assertEqual(url,
                         "https://phoneintelligence.abstractapi.com/v1/")
        self.assertEqual(kw["headers"]["Authorization"],
                         "Bearer abs-intel-key-1111")
        self.assertNotIn("abs-intel", url)
        self.assertNotIn("phone_registration", kw["params"]["fields"])
        self.assertNotIn("phone_messaging", kw["params"]["fields"])
        self.assertNotIn("phone_breaches", kw["params"]["fields"])
        self.assertIn("Vodafone Greece", str(items))

    def test_stored_validation_product_one_call(self):
        modules.set_api_key("abstractapi", "abs-valid-key-2222", "admin201",
                            product="validation")
        self.assertEqual(modules.abstractapi_product(), "validation")
        modules.begin_scan("full", "phone")
        calls = []

        async def fake_request(method, url, provider, module_id, **kw):
            calls.append((url, kw))
            return VALID_BODY, None

        with mock.patch.object(keyed_sources, "_request", fake_request):
            items = asyncio.run(
                keyed_sources.abstractapi_phone_items(FAKE, "GR"))
        self.assertEqual(len(calls), 1)
        url, kw = calls[0]
        self.assertEqual(url,
                         "https://phonevalidation.abstractapi.com/v1/")
        self.assertEqual(kw["params"]["api_key"], "abs-valid-key-2222")
        self.assertIn("Cosmote", str(items))
        st = next(s for s in modules.all_key_status()
                  if s["provider"] == "abstractapi")
        self.assertEqual(st["product"], "validation")
        self.assertEqual({p["id"] for p in st["products"]},
                         {"intelligence", "validation"})

    def test_research_401_guidance_el_en(self):
        modules.set_api_key("abstractapi", "abs-intel-key-1111", "admin201")
        modules.begin_scan("full", "phone")

        async def fake_401(method, url, provider, module_id, **kw):
            return None, keyed_sources._unknown(provider, 401)

        with mock.patch.object(keyed_sources, "_request", fake_401):
            items = asyncio.run(
                keyed_sources.abstractapi_phone_items(FAKE, "GR"))
        self.assertEqual(items[0]["status"], "unknown")
        self.assertIn("ξεχωριστό κλειδί", items[0]["value"])
        self.assertIn("Phone Validation", items[0]["value"])
        self.assertIn("Δοκιμή κλειδιού", items[0]["value"])
        en = i18n.translate_text(items[0]["value"], "en")
        self.assertIn("separate key", en)
        self.assertIn("Test key", en)


class KeyTestDetectionTests(Base):
    def run_test(self, responses):
        calls = []
        with mock.patch.object(keyed_sources.httpx, "AsyncClient",
                               fake_client(responses, calls)):
            result = asyncio.run(keyed_sources.test_provider_key(
                "abstractapi", "abs-candidate-key-3333"))
        return result, calls

    def test_intelligence_key_detected_first_try(self):
        result, calls = self.run_test(
            {"phoneintelligence": FakeResponse(200, INTEL_BODY)})
        self.assertTrue(result["ok"])
        self.assertEqual(result["product"], "intelligence")
        self.assertIn("Phone Intelligence", result["message"])
        self.assertEqual(len(calls), 1)
        self.assertNotIn("abs-candidate", calls[0][1])

    def test_validation_key_fallback_only_on_401(self):
        result, calls = self.run_test({
            "phoneintelligence": FakeResponse(401, {"error": {
                "code": "unauthorized"}}),
            "phonevalidation": FakeResponse(200, VALID_BODY)})
        self.assertTrue(result["ok"])
        self.assertEqual(result["product"], "validation")
        self.assertEqual(len(calls), 2)
        self.assertIn("phoneintelligence", calls[0][1])
        self.assertIn("phonevalidation", calls[1][1])

    def test_both_401_invalid_with_guidance(self):
        result, calls = self.run_test({
            "phoneintelligence": FakeResponse(401),
            "phonevalidation": FakeResponse(401)})
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], "invalid")
        self.assertIn("ξεχωριστό κλειδί", result["message"])
        self.assertEqual(len(calls), 2)

    def test_429_no_fallback_no_double_quota(self):
        result, calls = self.run_test(
            {"phoneintelligence": FakeResponse(429)})
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], "rate_limited")
        self.assertEqual(len(calls), 1)


class DocsTests(Base):
    def test_version_guide_readme(self):
        self.assertEqual(VERSION, "2.31.23")
        for lang in ("el", "en"):
            blob = str(guide.guide_view(lang))
            self.assertIn("Phone Intelligence", blob)
            self.assertIn("phoneintelligence", blob)
            self.assertIn("401", blob)
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("Version 2.31.23", readme)
        self.assertIn("Separate key per product", readme)
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertIn("## 2.31.23", changelog)
        app_js = (ROOT / "static/app.js").read_text(encoding="utf-8")
        self.assertIn("data-apikey-product", app_js)
        self.assertIn("apikey_product_note", app_js)


if __name__ == "__main__":
    unittest.main()
