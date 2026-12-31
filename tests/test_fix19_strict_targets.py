"""FIX-19 regression tests: strict exports remove company, hash and domain
targets everywhere. Partial also masks company names.

Synthetic data, offline."""
import io
import itertools
import json
import os
import tempfile
import unittest
import zipfile
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="osint-fix19-"))
os.environ.setdefault("AUTH_ENABLED", "true")
os.environ.setdefault("MONITORING_SCHEDULER", "false")

import httpx  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from pypdf import PdfReader  # noqa: E402

from app import auth, db, main, redaction, reports  # noqa: E402

DOMAIN = "nineteen-target.example.org"
COMPANY = "Deutsche Telekom AG"
MD5 = "0123456789abcdef0123456789abcdef"
SHA = "19" * 32
TARGETS = (("domain", DOMAIN), ("company", COMPANY), ("company", "Siemens"), ("hash", MD5),
           ("hash", SHA), ("person", "Zoravia Kelvinar"))
NEEDLES = ("zoravia", "kelvinar", "siemens", "nineteen-target", "deutsche telekom", "deutsche+telekom",
           "deutsche%20telekom", "deutsche-telekom", MD5, SHA)
NOTE = (f"Zoravia Kelvinar, Siemens. Saw {COMPANY.upper()} at www.{DOMAIN}. Hashes {MD5} and {SHA}. "
        f"Link https://{DOMAIN}/path and https://mail.{DOMAIN}/x")


async def _offline(self, request, *args, **kwargs):
    raise httpx.ConnectError("offline (test)", request=request)


def texts(name, data):
    """Every readable text of an export, ZIP members included."""
    if name.endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            for member in z.namelist():
                assert member != "report-pdf-error.txt"
                yield from texts(member, z.read(member))
    elif name.endswith(".pdf"):
        reader = PdfReader(io.BytesIO(data))
        joined = "\n".join(p.extract_text() for p in reader.pages)
        links = [str(a.get_object().get("/A", {}).get("/URI", ""))
                 for p in reader.pages for a in p.get("/Annots", [])]
        yield name, "\n".join([joined, joined.replace("\n", ""), *links,
                               str(reader.metadata)])
    else:
        yield name, data.decode("utf-8", "replace")


class StrictTargets(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        env = mock.patch.dict(os.environ, {
            "DATA_DIR": tempfile.mkdtemp(prefix="osint-fix19-")})
        env.start()
        cls.addClassCleanup(env.stop)
        patcher = mock.patch.object(httpx.AsyncClient, "send", _offline)
        patcher.start()
        cls.addClassCleanup(patcher.stop)
        main._rate.clear()
        db.init_db()
        auth.create_user("f19admin", "f19admin-password-123", "admin")
        cls.client = TestClient(main.app)
        cls.client.__enter__()
        cls.addClassCleanup(cls.client.__exit__, None, None, None)
        assert cls.client.post("/api/auth/login", json={
            "username": "f19admin",
            "password": "f19admin-password-123"}).status_code == 200
        cls.cid = cls.client.post("/api/cases", json={
            "title": f"Case on {COMPANY}", "description": NOTE,
            "reference": f"REF {DOMAIN}"}).json()["id"]
        cls.inv_ids = []
        for type_, target in TARGETS:
            main._rate.clear()
            r = cls.client.post("/api/investigate", json={
                "target": target, "type": type_, "case_id": cls.cid,
                "force": True})
            assert r.status_code == 200, (type_, r.text)
            cls.inv_ids.append(r.json()["id"])
        r = cls.client.post(f"/api/cases/{cls.cid}/notes",
                            json={"title": DOMAIN, "body": NOTE})
        assert r.status_code == 200, r.text
        # a map point titled after the company, as derived points are
        r = cls.client.post(f"/api/cases/{cls.cid}/map/points", json={
            "title": f"company: {COMPANY}", "note": DOMAIN,
            "lat": 37.9, "lon": 23.7})
        assert r.status_code == 200, r.text
        cls.stored = cls.snapshot()

    @classmethod
    def snapshot(cls):
        with db.connect() as conn:
            return [tuple(x) for x in conn.execute(
                "SELECT target, result_json, sha256 FROM investigations "
                "ORDER BY id")]

    def get(self, url):
        main._rate.clear()
        r = self.client.get(url)
        self.assertEqual(r.status_code, 200, (url, r.text[:200]))
        return r

    def exports(self, level, lang):
        case = f"/api/cases/{self.cid}"
        q = f"protection={level}&lang={lang}"
        for fmt in ("html", "txt", "json", "pdf"):
            yield f"case.{fmt}", self.get(f"{case}/report?format={fmt}&{q}")
            for inv in self.inv_ids:
                yield (f"single{inv}.{fmt}", self.get(
                    f"/api/investigations/{inv}/export?format={fmt}&{q}"))
        yield "dossier.html", self.get(f"{case}/report?format=dossier&{q}")
        for name, url in (("c.zip", "export.zip?"), ("s.json", "export/stix?"),
                          ("e.csv", "export/csv?"),
                          ("m.csv", "map/export?format=csv&"),
                          ("m.geojson", "map/export?format=geojson&")):
            yield name, self.get(f"{case}/{url}{q}")

    def test_strict_exports_never_show_the_targets(self):
        for lang in ("el", "en"):
            for name, response in self.exports("strict", lang):
                for member, text in texts(name, response.content):
                    low = text.lower()
                    for needle in NEEDLES:
                        with self.subTest((lang, name, member, needle)):
                            self.assertNotIn(needle, low)

    def test_partial_company_exports(self):
        for lang in ("el", "en"):
            for name, response in self.exports("partial", lang):
                for member, text in texts(name, response.content):
                    with self.subTest(lang=lang, file=name, member=member):
                        self.assertNotRegex(text.lower(), r"siemens|deutsche(?:[ +_-]|%20)*telekom|zoravia|kelvinar")
                        if member == "manifest.json":
                            self.assertIn("S***", text)

    def test_detached_target_labels_in_any_order(self):
        rows = [{"details": f"company: {COMPANY}"},
                {"id": "place-42-1", "title": f"company: {COMPANY}", "note": "Seat/address"},
                {"summary": "company: Siemens"},
                {"text": "person: Zoravia Kelvinar"}]
        for order in itertools.permutations(rows):
            for mode in ("partial", "strict"):
                guard = redaction.Redactor(mode)
                raw = [{"nested": [{key: f"{COMPANY}, Siemens, Zoravia Kelvinar"
                                    for key in ("reference", "source", "reason", "body")}]}, *order]
                guard.collect_context(raw)
                masked = guard.redact_structure(raw)
                self.assertNotRegex(str(masked), "Deutsche|Siemens|Zoravia|Kelvinar")
                guard.validate(masked)
                with self.assertRaises(redaction.RedactionValidationError):
                    reports._validate_rendered("<p>Zoravia Kelvinar</p>", guard)
                for row in rows:
                    with self.assertRaises(redaction.RedactionValidationError):
                        guard.validate(row)

    def test_company_validator_and_audit_only(self):
        for source in ({"type": "company", "target": "Siemens"},
                       {"action": "investigation_run", "details": "company: Siemens"}):
            guard = redaction.Redactor("partial")
            guard.collect_context(source)
            self.assertEqual(guard.redact_text("company: Siemens"), "company: S***")
            with self.assertRaises(redaction.RedactionValidationError):
                guard.validate("company: SIEMENS")
            with self.assertRaises(redaction.RedactionValidationError):
                reports._validate_rendered("<p>Siemens</p>", guard)

    def test_partial_policy_and_stored_data_are_unchanged(self):
        report = self.get(f"/api/cases/{self.cid}/report?format=txt"
                          "&protection=partial").text
        for visible in (DOMAIN, MD5):
            self.assertIn(visible, report)
        self.get(f"/api/cases/{self.cid}/report?format=txt&protection=strict")
        self.assertEqual(self.snapshot(), self.stored)

    def test_matching_is_bounded_and_keeps_integrity_hashes(self):
        redactor = redaction.Redactor("strict")
        redactor.collect_context([{"type": "domain", "target": "example.org"},
                                  {"type": "hash", "target": SHA}])
        self.assertEqual(redactor.redact_text("notexample.org my-example.org"),
                         "notexample.org my-example.org")
        out = redactor.redact_structure({"sha256": SHA, "note": SHA})
        self.assertEqual(out, {"sha256": SHA, "note": "[hash removed]"})
        self.assertEqual(redactor.redact_url("https://www.example.org/a"),
                         "https://www.redacted/[removed]")
        partial = redaction.Redactor("partial")
        partial.collect_context({"type": "domain", "target": "example.org"})
        self.assertEqual(partial.known_targets, {})


if __name__ == "__main__":
    unittest.main()
