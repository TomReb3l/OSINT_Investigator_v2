"""FIX-03 regression tests: protected (partial/strict/redacted) exports of
cases that contain username investigations. Synthetic data, offline.

The residual validator stays active everywhere: these tests also prove the
fail-closed behaviour and the accurate (mode-aware, localized) message."""
import io
import json
import os
import tempfile
import unittest
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="osint-fix03-"))
os.environ.setdefault("AUTH_ENABLED", "true")
os.environ.setdefault("MONITORING_SCHEDULER", "false")

import httpx  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app import auth, db, main, redaction  # noqa: E402

USER = "john.doe42"
LEAKS = (USER, "john_doe42", "johndoe42", "jane@example.com", "John Smith",
         "2101234567", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa")
TARGETS = [("username", USER), ("domain", "example.com"),
           ("email", "jane@example.com"), ("person", "John Smith"),
           ("phone", "+30 2101234567"),
           ("wallet", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"),
           ("ip", "8.8.8.8")]


async def _offline(self, request, **kwargs):
    raise httpx.ConnectError("offline (test)", request=request)


class HostRedaction(unittest.TestCase):
    """Root cause: a profile host such as <username>.tumblr.com was never
    scrubbed, so the residual check (correctly) blocked every export."""

    def test_username_in_host_is_masked_partial(self):
        r = redaction.Redactor("partial", known_usernames=[USER])
        out = r.redact_url(f"https://{USER}.tumblr.com/")
        self.assertNotIn(USER, out)
        self.assertEqual(r.find_residuals(out), [])
        self.assertTrue(out.endswith(".tumblr.com/"))

    def test_username_in_host_is_removed_strict_and_host_stays_parseable(self):
        r = redaction.Redactor("strict", known_usernames=[USER])
        out = r.redact_url(f"https://{USER}.wordpress.com/about")
        self.assertNotIn(USER, out)
        self.assertEqual(r.find_residuals(out), [])
        self.assertNotIn("[", out.split("//")[1].split("/")[0])
        from urllib.parse import urlsplit
        urlsplit(out)  # must not raise

    def test_unrelated_hosts_and_standard_mode_untouched(self):
        r = redaction.Redactor("partial", known_usernames=[USER])
        self.assertEqual(r.redact_url("https://example.com/"),
                         "https://example.com/")
        std = redaction.Redactor("standard", known_usernames=[USER])
        url = f"https://{USER}.tumblr.com/"
        self.assertEqual(std.redact_url(url), url)

    def test_second_root_cause_non_http_phone_link_validates(self):
        r = redaction.Redactor("partial")
        out = r.redact_url("viber://chat?number=+302101234567")
        self.assertNotIn("2101234567", out)
        self.assertEqual(r.find_residuals(out), [])

    def test_third_root_cause_search_operator_is_not_a_plate(self):
        r = redaction.Redactor("partial")
        self.assertEqual(r.find_residuals("te:linkedin.com site:linkedin.com"), [])
        # A real canonical plate is still detected and masked.
        self.assertIn("plate", r.find_residuals("GR:ABC1234"))
        self.assertNotIn("ABC1234", r.redact_text("GR:ABC1234"))
        self.assertIn("plate", r.find_residuals("gr:abc1234"))

    def test_username_candidate_variants_are_masked_and_validated(self):
        text = "thejohndoe42, johndoe42gr, john_doe42_official, John.Doe42"
        for mode in ("partial", "strict"):
            r = redaction.Redactor(mode, known_usernames=[USER])
            out = r.redact_text(text)
            self.assertNotIn("johndoe42", out.lower().replace("_", "")
                             .replace(".", ""), mode)
            self.assertEqual(r.find_residuals(out), [])
            # the validator itself now rejects an unmasked variant
            self.assertIn("username", r.find_residuals("thejohndoe42"))

    def test_short_usernames_do_not_overmask_ordinary_words(self):
        r = redaction.Redactor("partial", known_usernames=["anna"])
        self.assertEqual(r.redact_text("banana"), "banana")
        self.assertNotIn("anna", r.redact_text("contact anna today"))

    def test_validation_still_fails_closed(self):
        for mode in ("partial", "strict"):
            r = redaction.Redactor(mode)
            with self.assertRaises(redaction.RedactionValidationError) as cm:
                r.validate("contact jane@example.com")
            self.assertIn("email", cm.exception.findings)
            self.assertEqual(cm.exception.mode, mode)


class ProtectedExportMatrix(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        patcher = mock.patch.object(httpx.AsyncClient, "send", _offline)
        patcher.start()
        cls.addClassCleanup(patcher.stop)
        cls._env = mock.patch.dict(os.environ, {"DATA_DIR": tempfile.mkdtemp(prefix="osint-fix03-")})
        cls._env.start()
        cls.addClassCleanup(cls._env.stop)
        main._rate.clear()
        db.init_db()
        try:
            auth.create_user("fix03admin", "fix03-admin-password", "admin")
        except Exception:
            pass
        cls.client = TestClient(main.app)
        cls.client.__enter__()
        cls.addClassCleanup(cls.client.__exit__, None, None, None)
        cls.client.post("/api/auth/login", json={
            "username": "fix03admin", "password": "fix03-admin-password"})
        cls.cid = cls.client.post("/api/cases", json={
            "title": "Synthetic FIX-03", "description": "d"}).json()["id"]
        for type_, target in TARGETS:
            r = cls.client.post("/api/investigate", json={
                "target": target, "type": type_, "case_id": cls.cid,
                "force": True})
            assert r.status_code == 200, (type_, r.text)
        with db.connect() as conn:
            cls.stored_before = [tuple(x) for x in conn.execute(
                "SELECT id, target, result_json, sha256 FROM investigations "
                "ORDER BY id").fetchall()]

    def report(self, fmt, protection, lang="en"):
        return self.client.get(
            f"/api/cases/{self.cid}/report?format={fmt}&lang={lang}"
            f"&protection={protection}")

    def text_of(self, response, fmt):
        if fmt == "pdf":
            from pypdf import PdfReader
            return "\n".join(p.extract_text() for p in
                             PdfReader(io.BytesIO(response.content)).pages)
        return response.text

    def test_every_format_mode_and_language_succeeds_without_leaks(self):
        for lang in ("en", "el"):
            for fmt in ("html", "txt", "json", "pdf", "dossier"):
                for protection in ("partial", "strict"):
                    r = self.report(fmt, protection, lang)
                    tag = (lang, fmt, protection)
                    self.assertEqual(r.status_code, 200, (tag, r.text[:200]))
                    body = self.text_of(r, fmt)
                    for secret in LEAKS:
                        self.assertNotIn(secret, body, (tag, secret))
                    if fmt == "json":
                        self.assertTrue(json.loads(body))

    def test_legacy_redacted_flag_and_zip_packages(self):
        for fmt in ("html", "txt", "pdf", "dossier"):
            r = self.client.get(
                f"/api/cases/{self.cid}/report?format={fmt}&redacted=true")
            self.assertEqual(r.status_code, 200, (fmt, r.text[:200]))
        for protection in ("partial", "strict"):
            r = self.client.get(
                f"/api/cases/{self.cid}/export.zip?protection={protection}")
            self.assertEqual(r.status_code, 200, (protection, r.text[:200]))
            import zipfile
            with zipfile.ZipFile(io.BytesIO(r.content)) as z:
                for name in z.namelist():
                    if name.endswith((".html", ".txt", ".json", ".csv")):
                        body = z.read(name).decode("utf8", "replace")
                        for secret in LEAKS:
                            self.assertNotIn(secret, body, (protection, name))

    def test_standard_export_is_unprotected_and_unchanged(self):
        for fmt in ("html", "txt", "json", "pdf", "dossier"):
            r = self.report(fmt, "standard")
            self.assertEqual(r.status_code, 200, fmt)
        self.assertIn(USER, self.report("txt", "standard").text)

    def test_original_evidence_is_not_modified_by_exports(self):
        self.report("txt", "strict")
        self.report("dossier", "partial")
        with db.connect() as conn:
            after = [tuple(x) for x in conn.execute(
                "SELECT id, target, result_json, sha256 FROM investigations "
                "ORDER BY id").fetchall()]
        self.assertEqual(after, self.stored_before)


class BlockedExportMessages(unittest.TestCase):
    def blocked(self, mode, lang):
        exc = redaction.RedactionValidationError(["email"], mode)
        err = main._export_blocked(exc)
        self.assertEqual(err.status_code, 422)
        return main.i18n.translate_text(err.detail, lang)

    def test_partial_recommends_strict(self):
        self.assertIn("Try strict mode", self.blocked("partial", "en"))
        self.assertIn("Δοκίμασε strict", self.blocked("partial", "el"))

    def test_strict_never_recommends_strict(self):
        en = self.blocked("strict", "en")
        el = self.blocked("strict", "el")
        self.assertNotIn("Try strict", en)
        self.assertNotIn("Δοκίμασε strict", el)
        self.assertIn("even in strict mode", en)
        self.assertIn("ακόμη και σε strict", el)
        self.assertIn("(email)", en)
        # English text is fully translated; findings never carry values.
        self.assertNotRegex(en, r"[\u0370-\u03ff]")

    def test_message_contains_categories_only(self):
        err = main._export_blocked(redaction.RedactionValidationError(
            ["phone", "email"], "strict"))
        self.assertIn("(email, phone)", err.detail)


if __name__ == "__main__":
    unittest.main()
