"""FIX-26: the national form of a phone number is masked (partial) or removed
(strict) in every export, and blocks the export if it survives. Synthetic
data."""
import asyncio
import io
import json
import os
import re
import tempfile
import unittest
import zipfile
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="osint-fix26-"))
os.environ.setdefault("AUTH_ENABLED", "true")
os.environ.setdefault("MONITORING_SCHEDULER", "false")

from fastapi.testclient import TestClient  # noqa: E402
from pypdf import PdfReader  # noqa: E402

from app import auth, db, lookups, main  # noqa: E402
from app.redaction import RedactionValidationError, Redactor  # noqa: E402

# (number, national form, partial mask)
NUMBERS = (
    ("+1 202-555-0188", "(202) 555-0188", "202 *** **88"),
    ("+30 210 7654321", "21 0765 4321", "210 *** **21"),
    ("+44 20 7946 0958", "020 7946 0958", "020 *** **58"),
)


def leaks(national: str, text: str) -> bool:
    """National digits in any grouping, also URL-encoded or PDF-wrapped."""
    digits = re.sub(r"\D", "", national)
    plain = re.sub(r"%[0-9A-Fa-f]{2}", " ", text)
    return bool(re.search(
        r"(?<!\d)" + r"[\s()\-./+]*".join(digits) + r"(?!\d)", plain))


class NationalPhoneExports(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        env = mock.patch.dict(os.environ, {
            "DATA_DIR": tempfile.mkdtemp(prefix="osint-fix26-")})
        env.start()
        cls.addClassCleanup(env.stop)
        main._rate.clear()
        db.init_db()
        auth.create_user("f26admin", "f26admin-password-123", "admin")
        cls.client = TestClient(main.app)
        cls.client.__enter__()
        cls.addClassCleanup(cls.client.__exit__, None, None, None)
        assert cls.client.post("/api/auth/login", json={
            "username": "f26admin",
            "password": "f26admin-password-123"}).status_code == 200
        cls.results, cls.cases, cls.invs = {}, {}, {}
        for number, national, _mask in NUMBERS:
            result = asyncio.run(lookups.lookup_phone(number))
            cid = cls.client.post(
                "/api/cases", json={"title": "fix26 case"}).json()["id"]
            with db.connect() as conn:
                cls.invs[number] = conn.execute(
                    "INSERT INTO investigations (case_id, target, type, "
                    "confidence, result_json, sources_json, sha256, "
                    "created_by, created_at, normalized_target) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?)",
                    (cid, number, "phone", "ανεπιβεβαίωτο",
                     json.dumps(result), "[]", db.canonical_hash(result),
                     "f26admin", db.utcnow(), number)).lastrowid
            db.audit("f26admin", "investigation_run", case_id=cid,
                     details=f"phone: {number}")
            assert cls.client.post(
                f"/api/cases/{cid}/notes",
                json={"body": f"Called back from {national}."}
            ).status_code == 200
            cls.results[number], cls.cases[number] = result, cid
        cls.stored = cls.snapshot()

    @classmethod
    def snapshot(cls):
        with db.connect() as conn:
            return [tuple(x) for x in conn.execute(
                "SELECT target, result_json, sha256 FROM investigations")]

    def read(self, name, response):
        if name.endswith("pdf"):
            return "\n".join(p.extract_text() for p in
                             PdfReader(io.BytesIO(response.content)).pages)
        if name.endswith("zip"):
            with zipfile.ZipFile(io.BytesIO(response.content)) as z:
                return "\n".join(
                    self.read(n, type("R", (), {"content": z.read(n)}))
                    if n.endswith(".pdf")
                    else z.read(n).decode("utf-8", "replace")
                    for n in z.namelist())
        return response.text

    def outputs(self, number, level, lang):
        cid, inv = self.cases[number], self.invs[number]
        query = f"lang={lang}&protection={level}"
        urls = {f"case-{f}": f"/api/cases/{cid}/report?format={f}&{query}"
                for f in ("json", "txt", "html", "pdf", "dossier")}
        urls["case-zip"] = f"/api/cases/{cid}/export.zip?{query}"
        for f in ("stix", "csv"):
            urls[f"case-{f}"] = f"/api/cases/{cid}/export/{f}?{query}"
        for f in ("json", "txt", "html", "pdf"):
            urls[f"single-{f}"] = (
                f"/api/investigations/{inv}/export?format={f}&{query}")
        for name, url in urls.items():
            main._rate.clear()
            r = self.client.get(url)
            self.assertEqual(r.status_code, 200, (url, r.text[:200]))
            yield name, self.read(name, r)
        for f in ("json", "txt", "html", "pdf"):
            main._rate.clear()
            r = self.client.post(
                "/api/investigations/ephemeral/export", json={
                    "investigation": {"result": self.results[number]},
                    "format": f, "lang": lang, "protection": level})
            self.assertEqual(r.status_code, 200, (f, r.text[:200]))
            yield f"ephemeral-{f}", self.read(f, r)

    def check(self, level):
        for number, national, mask in NUMBERS:
            for lang in ("en", "el"):
                for name, text in self.outputs(number, level, lang):
                    where = (number, level, lang, name)
                    self.assertFalse(leaks(national, text), where)
                    if name.endswith(("-json", "-txt", "-html")):
                        expected = mask if level == "partial" \
                            else "[phone removed]"
                        self.assertIn(expected, text, where)
        self.assertEqual(self.snapshot(), self.stored)

    def test_partial_masks_everywhere(self):
        self.check("partial")

    def test_strict_removes_everywhere(self):
        self.check("strict")

    def test_standard_keeps_the_number(self):
        for number, national, _mask in NUMBERS:
            text = dict(self.outputs(number, "standard", "en"))["case-txt"]
            self.assertIn(national, text)

    def test_validator_blocks_a_surviving_national_form(self):
        for number, national, _mask in NUMBERS:
            for level in ("partial", "strict"):
                redactor = Redactor(level)
                redactor.collect_context({"type": "phone", "target": number})
                for text in (national, national.replace(" ", "."),
                             f"q=%22{national.replace(' ', '%20')}%22"):
                    with self.assertRaises(RedactionValidationError) as caught:
                        redactor.validate({"summary": text})
                    self.assertIn("phone", caught.exception.findings)

    def test_learned_from_label_and_audit_row_alone(self):
        for number, national, _mask in NUMBERS:
            for context in (
                    {"label": "National format", "value": national},
                    {"action": "investigation_run",
                     "details": f"phone: {number}"}):
                redactor = Redactor("strict")
                redactor.collect_context(context)
                self.assertNotIn(
                    national, redactor.redact_text(f"note {national} end"))


if __name__ == "__main__":
    unittest.main()
