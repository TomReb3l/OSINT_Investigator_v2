"""FIX-14 regression tests: partial/strict exports blocked by false positives.

The rendered-output check read layout artifacts as identifiers: the JSON
escape "\\n" glued an "n" to the next word (plate), and the PDF line wrap cut
a Wayback timestamp (phone) or a UUID (IBAN) in two. Synthetic data, offline."""
import io
import os
import tempfile
import unittest
import zipfile
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="osint-fix14-"))
os.environ.setdefault("AUTH_ENABLED", "true")
os.environ.setdefault("MONITORING_SCHEDULER", "false")

import httpx  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from pypdf import PdfReader  # noqa: E402
from reportlab.pdfgen import canvas  # noqa: E402

from app import auth, db, main, redaction, reports  # noqa: E402

LEVELS = ("partial", "strict")
UUID = "ab12cd34-ab12-4cd3-ab12-ab12cd34ef56"
WAYBACK = "web.archive.org/web/20261227101112/"

NOTE = """Synthetic note
at 2026 the vehicle ABC-1234 was seen
IP 2026 check, IP 203.0.113.45
REF-2026-1227 / QA-SYN-2026-12-27
call 6912345678 or +30 2101234567
IBAN GR16 0110 1250 0000 0001 2300 695
mail jane.roe@example.com
of 2025 and Dec 2026"""

CASES = (
    [("ip", "203.0.113.45"), ("domain", "example.com"),
     ("email", "jane.roe@example.com"), ("username", "synthuser77"),
     ("phone", "+30 6912345678"), ("plate", "ABC1234"),
     ("iban", "GR1601101250000000012300695"),
     ("iban", "DE89370400440532013000"),
     ("url", "https://example.org/path/page?id=12345"),
     ("wallet", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"),
     ("vin", "WVWZZZ1JZXW000001")],
    [("plate", "ABC1234")],
)

SECRETS = ("203.0.113.45", "jane.roe@example.com", "synthuser77",
           "6912345678", "2101234567", "ABC1234", "ABC-1234",
           "GR1601101250000000012300695", "DE89370400440532013000",
           "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", "WVWZZZ1JZXW000001")


async def _providers(self, request, *args, **kwargs):
    """Synthetic provider answers: scan UUIDs and Wayback snapshots."""
    scan = {"task": {"url": "https://example.org/", "uuid": UUID,
                     "time": "2026-12-27T10:11:12.000Z"},
            "page": {"url": "https://example.org/", "ip": "203.0.113.45",
                     "domain": "example.com", "title": "Synthetic page"},
            "_id": UUID}
    body = {"results": [scan], "total": 1, "Status": 0, "Answer": [],
            "archived_snapshots": {"closest": {
                "available": True, "timestamp": "20261227101112",
                "url": f"http://{WAYBACK}https://example.org/",
                "status": "200"}}}
    if "cdx" in str(request.url):
        body = [["timestamp", "original", "statuscode"],
                ["20261227101112", "https://example.org/", "200"]]
    return httpx.Response(200, json=body, request=request)


def pdf_text(data):
    return "\n".join(p.extract_text() for p in PdfReader(io.BytesIO(data)).pages)


def pdf_bytes(*lines):
    buf = io.BytesIO()
    page = canvas.Canvas(buf)
    for row, line in enumerate(lines):
        page.drawString(40, 800 - 16 * row, line)
    page.save()
    return buf.getvalue()


class ProtectedExportFalsePositives(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        env = mock.patch.dict(os.environ, {
            "DATA_DIR": tempfile.mkdtemp(prefix="osint-fix14-")})
        env.start()
        cls.addClassCleanup(env.stop)
        patcher = mock.patch.object(httpx.AsyncClient, "send", _providers)
        patcher.start()
        cls.addClassCleanup(patcher.stop)
        main._rate.clear()
        db.init_db()
        auth.create_user("f14admin", "f14admin-password-123", "admin")
        cls.client = TestClient(main.app)
        cls.client.__enter__()
        cls.addClassCleanup(cls.client.__exit__, None, None, None)
        assert cls.client.post("/api/auth/login", json={
            "username": "f14admin",
            "password": "f14admin-password-123"}).status_code == 200
        cls.cases = []
        for index, targets in enumerate(CASES):
            cid = cls.client.post("/api/cases", json={
                "title": f"Synthetic fix14 {index}",
                "reference": "QA-SYN-2026-12-27"}).json()["id"]
            for type_, target in targets:
                main._rate.clear()
                r = cls.client.post("/api/investigate", json={
                    "target": target, "type": type_, "case_id": cid,
                    "force": True})
                assert r.status_code == 200, (type_, r.text)
            r = cls.client.post(f"/api/cases/{cid}/notes",
                                json={"title": "note", "body": NOTE})
            assert r.status_code == 200, r.text
            cls.cases.append(cid)

    def assert_clean(self, name, data, tag):
        if name.endswith(".zip"):
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                self.assertNotIn("report-pdf-error.txt", z.namelist(), tag)
                for member in z.namelist():
                    self.assert_clean(member, z.read(member), (*tag, member))
            return
        text = pdf_text(data) if name.endswith(".pdf") \
            else data.decode("utf-8", "replace")
        joined = text.replace("\n", "")
        for secret in SECRETS:
            self.assertNotIn(secret, text, (tag, secret))
            self.assertNotIn(secret, joined, (tag, secret))

    def test_every_format_and_level_succeeds_without_leaks(self):
        exports = [(f"r.{f}", f"report?format={f}&")
                   for f in ("html", "txt", "json", "pdf")]
        exports += [("dossier.html", "report?format=dossier&"),
                    ("case.zip", "export.zip?"), ("s.json", "export/stix?"),
                    ("e.csv", "export/csv?"),
                    ("m.csv", "map/export?format=csv&"),
                    ("m.geojson", "map/export?format=geojson&")]
        for cid in self.cases:
            for level in LEVELS:
                for lang in ("el", "en"):
                    for name, url in exports:
                        tag = (cid, level, lang, name)
                        with self.subTest(tag):
                            main._rate.clear()
                            r = self.client.get(
                                f"/api/cases/{cid}/{url}protection={level}"
                                f"&lang={lang}")
                            self.assertEqual(r.status_code, 200,
                                             (tag, r.text[:200]))
                            self.assert_clean(name, r.content, tag)

    def test_failing_zip_manifest_is_422_and_logged_as_blocked(self):
        original = redaction.Redactor.validate

        def validate(redactor, value):
            if isinstance(value, dict) and "audit_summary" in value:
                raise redaction.RedactionValidationError(["plate"],
                                                         redactor.mode)
            return original(redactor, value)

        with db.connect() as conn:
            mark = conn.execute("SELECT MAX(id) FROM audit_log").fetchone()[0]
        main._rate.clear()
        with mock.patch.object(redaction.Redactor, "validate", validate):
            r = self.client.get(f"/api/cases/{self.cases[1]}/export.zip"
                                "?protection=partial")
        self.assertEqual(r.status_code, 422, r.text[:200])
        with db.connect() as conn:
            rows = [tuple(x) for x in conn.execute(
                "SELECT action, details FROM audit_log WHERE id>?", (mark,))]
        self.assertEqual(rows, [("export_blocked",
                                 "μορφή: zip protection=partial")])


class DetectionIsNotWeakened(unittest.TestCase):
    """The rendered-output check on its own, with redaction bypassed."""

    IDENTIFIERS = {"plate": "ABC1234", "phone": "6912345678",
                   "email": "jane.roe@example.com", "ip": "203.0.113.45",
                   "iban": "GR1601101250000000012300695"}

    def export(self, render, body, level):
        original = reports._prepare

        def unredacted(*args, **kwargs):
            out = original(*args, **{**kwargs, "protection": "standard"})
            return (*out[:-1], redaction.Redactor(level))

        case = {"id": 1, "title": "Synthetic", "status": "ανοικτή",
                "created_at": "2026-12-27T10:00:00+00:00"}
        note = {"body": body, "created_at": case["created_at"]}
        with mock.patch.object(reports, "_prepare", unredacted):
            return render(case, [], [note], [], [], protection=level)

    def test_json_and_pdf_still_block_real_identifiers(self):
        for render in (reports.report_json, reports.report_pdf):
            for level in LEVELS:
                for category, value in self.IDENTIFIERS.items():
                    with self.subTest((render.__name__, level, category)):
                        # at the start of a line: JSON used to hide this one
                        with self.assertRaises(
                                redaction.RedactionValidationError) as cm:
                            self.export(render, f"first line\n{value}", level)
                        self.assertIn(category, cm.exception.findings)

    def test_only_values_from_the_export_data_are_rejoined(self):
        source = [{"url": f"http://{WAYBACK}https://example.org/",
                   "link": f"https://urlscan.io/result/{UUID}/"}]
        wrapped = pdf_bytes("http://web.archive.org/web/202612271011",
                            "12/https://example.org/",
                            "https://urlscan.io/result/ab12cd34-ab12-4cd3-",
                            "ab12-ab12cd34ef56/")
        redactor = redaction.Redactor("partial")
        self.assertEqual(reports._validate_rendered(
            wrapped, redactor, source=source), wrapped)
        with self.assertRaises(redaction.RedactionValidationError):
            reports._validate_rendered(wrapped, redactor)
        for extra in ("call 6912345678", "IBAN GR16 0110 1250 0000 0001"
                      " 2300 695", "other 20261227999999"):
            with self.subTest(extra), self.assertRaises(
                    redaction.RedactionValidationError):
                reports._validate_rendered(
                    pdf_bytes(f"http://{WAYBACK}x", extra), redactor,
                    source=source)

    def test_unwrap_leaves_other_line_breaks(self):
        text = "a 2026-12-\n27 b\n6912\n345678"
        self.assertEqual(reports._unwrap(text, {"2026-12-27"}),
                         "a 2026-12-27 b\n6912\n345678")


if __name__ == "__main__":
    unittest.main()
