"""Offline regression cases for 1.9.15: dotted abbreviations in company names."""
import io
import os
import tempfile
import unittest
import zipfile
from unittest.mock import patch

from fastapi.testclient import TestClient
from pypdf import PdfReader

from app import db, main, redaction

# A real contracting authority from TED: «i.d.» stands for "in der".
ABBREVIATED = "Stadtwerke Neumarkt i.d.OPf. Energie GmbH"


def readable(data: bytes) -> str:
    """Text of an export response; ZIP members are read one by one."""
    if data.startswith(b"%PDF"):
        return " ".join(page.extract_text() for page in PdfReader(io.BytesIO(data)).pages)
    if data.startswith(b"PK"):
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            return "\n".join(readable(archive.read(name)) for name in archive.namelist())
    return data.decode("utf-8")


class CompanyNamePattern(unittest.TestCase):
    def test_initials_and_connectives_alone_are_not_the_company(self):
        cases = {ABBREVIATED: ("id", "did", "i.d.", "d i"),
                 "Bank of the West Ltd": ("of the", "the of")}
        for name, words in cases.items():
            pattern = redaction._target_regex(name, "company")
            for word in words:
                with self.subTest(name=name, word=word):
                    self.assertIsNone(pattern.search(f"a source {word} not respond"))

    def test_real_spellings_are_still_found(self):
        cases = {
            ABBREVIATED: (ABBREVIATED, "Stadtwerke Neumarkt", "neumarkt-energie",
                          "StadtwerkeNeumarktidOPfEnergie", "i.d.OPf", "Neumarkt i.d."),
            "Bank of the West Ltd": ("Bank of the West", "bankofthewest", "the West Bank"),
            "A.B. Vassilopoulos SA": ("A.B. Vassilopoulos", "ABVassilopoulos",
                                      "ab-vassilopoulos"),
        }
        for name, spellings in cases.items():
            pattern = redaction._target_regex(name, "company")
            for spelling in spellings:
                with self.subTest(name=name, spelling=spelling):
                    match = pattern.search(f"see {spelling} here")
                    self.assertIsNotNone(match)
                    self.assertEqual(match.group(0).casefold(), spelling.casefold().rstrip("."))


class AbbreviatedBuyerExports(unittest.TestCase):
    """The case that returned 422 "company" for every protected export."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.enterContext(patch.dict(os.environ, DATA_DIR=tmp.name, AUTH_ENABLED="false",
                                     MONITORING_SCHEDULER="false"))
        db.init_db()
        main._rate.clear()
        self.client = self.enterContext(TestClient(main.app))
        self.case_id = self.client.post("/api/cases", json={"title": "Synthetic"}).json()["id"]
        notice = {"label": "TED", "module": "ted", "value": f"2026-12-31 · {ABBREVIATED} · Germany – Batteries"}
        main.store_investigation(
            dict(type="company", target="Siemens", summary="Siemens", entities=[],
                 sources=[], caveats=["The source did not respond for this record id."],
                 sections=[{"title": "TED", "items": [notice]}]),
            self.case_id, "unverified", "qa")

    def test_every_protected_export_succeeds_without_the_names(self):
        paths = [f"report?format={fmt}&" for fmt in ("html", "json", "pdf", "txt", "dossier")]
        for mode in ("partial", "strict"):
            for path in [*paths, "export.zip?"]:
                for lang in ("el", "en"):
                    with self.subTest(mode=mode, path=path, lang=lang):
                        main._rate.clear()
                        response = self.client.get(
                            f"/api/cases/{self.case_id}/{path}protection={mode}&lang={lang}")
                        self.assertEqual(response.status_code, 200, response.content[:160])
                        text = readable(response.content).casefold()
                        for name in ("siemens", "stadtwerke", "neumarkt"):
                            self.assertNotIn(name, text)


if __name__ == "__main__":
    unittest.main()
