"""Protected exports must hide a person target in every form, not only as typed.

Reported on the demo server: the partial PDF of «Vladimir Vladimirovich Putin»
still showed «vladimir.p» and «P***ovich Vladimir». Synthetic data, offline.
"""
import io
import os
import re
import tempfile
import unittest
import zipfile
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="osint-person-"))
os.environ.setdefault("AUTH_ENABLED", "true")
os.environ.setdefault("MONITORING_SCHEDULER", "false")

import httpx  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from pypdf import PdfReader  # noqa: E402

from app import auth, db, main, redaction  # noqa: E402
from app.person_names import PersonNames  # noqa: E402

TARGET = "Ivan Testovich Samplev"
# The patronymic begins with the first name, so the derived username
# «samplev.ivan» matches part of «Samplev Ivanovich».
PATRONYMIC = "Ivan Ivanovich Samplev"
# Fragments of the name, and of its Greek counterpart, that must not survive.
FRAGMENTS = re.compile(r"ivan|testovich|ovich|samplev|isampl|παπαδ|papad|giorg",
                       re.IGNORECASE)
# The same person the way other sources write them.
VARIANTS = (
    "SAMPLEV, Ivan Testovich", "Samplev Testovich Ivan", "ivan.s", "isamplev",
    "samplevi", "ivan_samplev", "ivansamplev1", "theivans",
    "Samplev%20Ivan", "https://example.org/u/ivan.s",
    "https://www.ivansamplev.example/about",
    "https://example.org/search?q=%22Samplev+Ivan%22",
)


async def _offline(self, request, **kwargs):
    raise httpx.ConnectError("offline (test)", request=request)


def _pdf_text(data: bytes) -> str:
    reader = PdfReader(io.BytesIO(data))
    links = [str(a.get_object().get("/A", {}).get("/URI", ""))
             for page in reader.pages for a in (page.get("/Annots") or [])]
    return "\n".join([p.extract_text() for p in reader.pages] + links)


class Matching(unittest.TestCase):
    def names(self, target):
        names = PersonNames()
        names.add(target)
        return names

    def test_username_pattern_reused_without_skipping_validation(self):
        for mode in ("partial", "strict"):
            redactor = redaction.Redactor(mode, known_usernames={"samplev_test"})
            with mock.patch.object(redaction, "_username_regex",
                                   wraps=redaction._username_regex) as compile_user:
                for _ in range(3):
                    self.assertNotIn("samplev", redactor.redact_text("samplev_test"))
                with self.assertRaises(redaction.RedactionValidationError):
                    redactor.validate("samplev_test")
                compile_user.assert_called_once_with("samplev_test")
                redactor.collect_context({"type": "username", "target": "other_test"})
                with self.assertRaises(redaction.RedactionValidationError):
                    redactor.validate("other_test")

    def test_variants_are_masked_in_both_modes(self):
        investigation = {"type": "person", "target": TARGET,
                         "result": {"notes": list(VARIANTS)}}
        for mode in ("partial", "strict"):
            out, _ = redaction.redact_value(investigation, mode)
            for before, after in zip(VARIANTS, out["result"]["notes"]):
                self.assertIsNone(FRAGMENTS.search(after), (mode, before, after))

    def test_derived_username_never_leaves_the_end_of_a_word(self):
        record = {"type": "person", "target": PATRONYMIC, "result": {
            "entities": [{"type": "username", "value": "samplev.ivan"}],
            "notes": ['Bing — "Samplev Ivanovich Ivan"']}}
        for mode, expected in (("partial", 'Bing — "S*** I*** I***"'),
                               ("strict", 'Bing — "[removed] [removed] '
                                          '[removed]"')):
            out, _ = redaction.redact_value(record, mode)
            self.assertEqual(out["result"]["notes"], [expected])

    def test_greek_accents_case_inflection_and_latin_spellings(self):
        names = self.names("Γιώργος Παπαδόπουλος | Πάτρα")
        for text in ("ΠΑΠΑΔΟΠΟΥΛΟΣ", "του Παπαδόπουλου", "giorgos.p",
                     "gpapadopoulos", "Papadopulos"):
            self.assertTrue(names.found_in(text), text)
        # The city filter is not part of the name.
        self.assertFalse(names.found_in("Πάτρα"))

    def test_unrelated_words_stay(self):
        names = self.names("Anna Lee")
        for text in ("banana", "leek", "channel", "a.l", "planned"):
            self.assertFalse(names.found_in(text), text)
        self.assertTrue(names.found_in("annalee"))

    def test_validator_blocks_a_surviving_variant(self):
        redactor = redaction.Redactor("strict")
        redactor.collect_context({"type": "person", "target": TARGET})
        self.assertIn("name", redactor.find_residuals("seen: ivan.s"))

    def test_standard_mode_and_other_cases_are_untouched(self):
        record = {"type": "person", "target": TARGET}
        self.assertEqual(redaction.redact_value(record, "standard")[0], record)
        other = {"type": "domain", "target": "example.org", "note": "Samplev"}
        self.assertEqual(
            redaction.redact_value(other, "partial")[0]["note"], "Samplev")


class ProtectedExportMatrix(unittest.TestCase):
    """Every protected download of a case with person investigations."""

    @classmethod
    def setUpClass(cls):
        for patcher in (
                mock.patch.object(httpx.AsyncClient, "send", _offline),
                mock.patch.dict(os.environ, {
                    "DATA_DIR": tempfile.mkdtemp(prefix="osint-person-"),
                    "OSINT_LIST_DOWNLOADS": "false"})):
            patcher.start()
            cls.addClassCleanup(patcher.stop)
        main._rate.clear()
        db.init_db()
        try:
            auth.create_user("personadmin", "person-admin-password", "admin")
        except Exception:
            pass
        cls.client = TestClient(main.app)
        cls.client.__enter__()
        cls.addClassCleanup(cls.client.__exit__, None, None, None)
        cls.client.post("/api/auth/login", json={
            "username": "personadmin", "password": "person-admin-password"})
        cls.case = cls.client.post("/api/cases", json={
            "title": "Synthetic names", "description": "d"}).json()["id"]
        cls.ids = []
        for target in (TARGET, PATRONYMIC, "Γιώργος Παπαδόπουλος"):
            response = cls.client.post("/api/investigate", json={
                "target": target, "type": "person", "case_id": cls.case,
                "force": True})
            assert response.status_code == 200, response.text
            cls.ids.append(response.json()["id"])

    def paths(self, mode):
        case = f"/api/cases/{self.case}"
        for lang in ("en", "el"):
            query = f"protection={mode}&lang={lang}"
            for fmt in ("html", "pdf", "json", "txt"):
                for inv in self.ids:
                    yield f"/api/investigations/{inv}/export?format={fmt}&{query}"
                yield f"{case}/report?format={fmt}&{query}"
            yield f"{case}/report?format=dossier&{query}"
            yield f"{case}/export.zip?{query}"
            for path in ("export/stix?", "export/csv?",
                         "map/export?format=csv&", "map/export?format=geojson&"):
                yield f"{case}/{path}{query}"

    def texts(self, response):
        content = response.content
        if content.startswith(b"%PDF"):
            return [_pdf_text(content)]
        if content.startswith(b"PK"):
            archive = zipfile.ZipFile(io.BytesIO(content))
            return [_pdf_text(data) if name.endswith(".pdf")
                    else data.decode("utf-8")
                    for name in archive.namelist()
                    for data in [archive.read(name)]]
        return [content.decode("utf-8-sig")]

    def test_no_fragment_of_any_name_survives(self):
        for mode in ("partial", "strict"):
            for path in self.paths(mode):
                main._rate.clear()
                response = self.client.get(path)
                self.assertEqual(response.status_code, 200,
                                 (path, response.text[:200]))
                for text in self.texts(response):
                    found = [text[max(m.start() - 20, 0):m.end() + 20]
                             for m in FRAGMENTS.finditer(text)]
                    self.assertEqual(found[:3], [], path)


if __name__ == "__main__":
    unittest.main()
