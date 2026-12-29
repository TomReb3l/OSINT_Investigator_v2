"""FIX-17 regression tests: a note title ending in ":" must not block exports.

It rendered as «Findings::», whose «::» the validator reads as an IPv6
address. Detection itself is unchanged. Synthetic data, offline."""
import io
import os
import tempfile
import unittest
import zipfile
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="osint-fix17-"))
os.environ.setdefault("AUTH_ENABLED", "true")
os.environ.setdefault("MONITORING_SCHEDULER", "false")

from fastapi.testclient import TestClient  # noqa: E402
from pypdf import PdfReader  # noqa: E402

from app import auth, db, main, redaction, reports  # noqa: E402

LEVELS = ("partial", "strict")
# title, pinned, tags, entity_ref: every way a heading can end in ":"
NOTES = (("Findings:", False, [], ""), ("Σύνοψη:", True, [], ""),
         ("Results: ", False, [], ""), ("t", False, ["todos:"], ""),
         ("t", False, [], "misc:"))
ADDRESSES = ("::1", "fe80::", "fe80::1", "2001:db8::", "2001:db8::8a2e:370",
             "::ffff:192.0.2.1", "2001:0db8:0000:0000:0000:ff00:0042:8329")


class NoteTitleColon(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        env = mock.patch.dict(os.environ, {
            "DATA_DIR": tempfile.mkdtemp(prefix="osint-fix17-")})
        env.start()
        cls.addClassCleanup(env.stop)
        main._rate.clear()
        db.init_db()
        auth.create_user("f17admin", "f17admin-password-123", "admin")
        cls.client = TestClient(main.app)
        cls.client.__enter__()
        cls.addClassCleanup(cls.client.__exit__, None, None, None)
        assert cls.client.post("/api/auth/login", json={
            "username": "f17admin",
            "password": "f17admin-password-123"}).status_code == 200
        cls.cid = cls.client.post(
            "/api/cases", json={"title": "Synthetic fix17"}).json()["id"]
        for title, pinned, tags, ref in NOTES:
            r = cls.client.post(f"/api/cases/{cls.cid}/notes", json={
                "title": title, "body": "nothing sensitive", "pinned": pinned,
                "tags": tags, "entity_ref": ref})
            assert r.status_code == 200, r.text

    def test_every_format_and_level_succeeds(self):
        urls = [f"report?format={f}&" for f in
                ("html", "txt", "json", "pdf", "dossier")] + ["export.zip?"]
        for level in LEVELS:
            for lang in ("el", "en"):
                for url in urls:
                    with self.subTest((level, lang, url)):
                        main._rate.clear()
                        r = self.client.get(
                            f"/api/cases/{self.cid}/{url}protection={level}"
                            f"&lang={lang}")
                        self.assertEqual(r.status_code, 200, r.text[:200])
                        if url.startswith("export.zip"):
                            with zipfile.ZipFile(io.BytesIO(r.content)) as z:
                                self.assertNotIn("report-pdf-error.txt",
                                                 z.namelist())
                        text = ("\n".join(p.extract_text() for p in PdfReader(
                            io.BytesIO(r.content)).pages)
                            if "format=pdf" in url else
                            "" if url.startswith("export.zip") else r.text)
                        self.assertNotIn("Findings::", text)
                        if text and "format=json" not in url:
                            self.assertIn("Findings:", text)

    def test_real_ipv6_is_still_detected_and_masked(self):
        for level in LEVELS:
            redactor = redaction.Redactor(level)
            for address in ADDRESSES:
                for text in (address, f"Findings: {address}",
                             f"host {address} up"):
                    with self.subTest((level, text)):
                        self.assertIn("ip", redactor.find_residuals(text))
                        self.assertNotIn(address, redactor.redact_text(text))

    def test_address_in_a_note_never_leaves_unmasked(self):
        case = {"id": 1, "title": "Synthetic", "status": "ανοικτή",
                "created_at": "2026-12-27T10:00:00+00:00"}
        for address in ADDRESSES:
            note = {"title": f"host {address}", "body": address,
                    "created_at": case["created_at"]}
            for level in LEVELS:
                for render in (reports.report_txt, reports.report_html):
                    with self.subTest((address, level, render.__name__)):
                        self.assertNotIn(address, render(
                            case, [], [note], [], [], protection=level))

    def test_separator(self):
        self.assertEqual(reports._note_sep("Findings:"), "")
        self.assertEqual(reports._note_sep("Findings"), ":")
        self.assertEqual(reports._note_sep(""), ":")


if __name__ == "__main__":
    unittest.main()
