"""Offline regression cases for the 1.9.13 review."""
import io
import os
import zipfile
import tempfile
import unittest
from unittest.mock import patch

from pypdf import PdfReader
from fastapi.testclient import TestClient

from app import correlation, db, main, redaction


class MixedCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.enterContext(patch.dict(os.environ, DATA_DIR=tmp.name, AUTH_ENABLED="false",
                                     MONITORING_SCHEDULER="false"))
        db.init_db()
        main._rate.clear()
        self.client = self.enterContext(TestClient(main.app))
        self.cid = self.client.post("/api/cases", json={"title": "Synthetic"}).json()["id"]

    def test_exports(self):
        targets = [('company', 'Siemens'), ('company', 'Deutsche Telekom AG'),
                   ('person', 'Linus Tervalon'), ('person', 'Zoravia Kelvinar'),
                   ('username', 'qaexample'), ('email', 'qaexample@example.org'),
                   ('phone', '+306912345678'), ('domain', 'example.org'), ('ip', '203.0.113.77'),
                   ('wallet', 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t'),
                   ('wallet', '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa'),
                   ('wallet', '0x' + 'ab' * 20), ('iban', 'GR1601101250000000012300695')]
        for kind, value in targets:
            inv = main.store_investigation(dict(type=kind, target=value, summary=value,
                                                sections=[], entities=[], sources=[], caveats=[]),
                                           self.cid, "unverified", "qa")
        base = f"/api/cases/{self.cid}/"
        note = " / ".join(v for _, v in targets) + " / Linus TervalonSiemens"
        self.assertEqual(self.client.post(base + "notes", json={"body": note}).status_code, 200)
        finding = self.client.post(f"/api/investigations/{inv['id']}/manual-checks", json=dict(
            source="Google", finding_url="https://example.org/test",
            finding_result="possible", note="synthetic"))
        self.assertEqual(finding.status_code, 200)
        for mode in ("partial", "strict"):
            validator = redaction.Redactor(mode)
            validator.collect_context(dict(type="company", target="Siemens"))
            self.assertIn("company", validator.find_residuals("Siemens"))
            for path in ("report?format=dossier&", "export.zip?"):
                with self.subTest(mode=mode, path=path):
                    response = self.client.get(base + path + "lang=en&protection=" + mode)
                    self.assertEqual(response.status_code, 200, response.content[:160])
                    members = [response.content]
                    if path.startswith("export"):
                        with zipfile.ZipFile(io.BytesIO(response.content)) as archive:
                            members = [archive.read(name) for name in archive.namelist()]
                    for data in members:
                        if data.startswith(b"%PDF"):
                            data = " ".join(page.extract_text() for page in
                                            PdfReader(io.BytesIO(data)).pages).encode()
                        for needle in (b"siemens", b"deutsche telekom"):
                            self.assertNotIn(needle, data.lower())

    def test_demo_filter_and_checklist(self):
        checks = {x["key"]: x["done"] for x in main.case_checklist(self.cid)}
        self.assertFalse(checks["opencar"])
        self.assertFalse(checks["foritotita"])
        path = "/api/cases?tag=DEMO"
        self.assertEqual(self.client.get(path).json(), [])
        demo = self.client.post("/api/cases/demo?lang=en").json()
        self.assertEqual([x["id"] for x in self.client.get(path).json()], [demo["id"]])

    def test_extracted_phone(self):
        invs = [dict(id=i, case_id=1, target="Siemens", type=k,
                     result={"summary": "2533662026", "entities": []})
                for i, k in enumerate(["company", "person"])]
        rows = correlation.find_correlations(1, invs)
        self.assertTrue(rows)
        self.assertIn("Τηλέφωνο", rows[0]["explanation_el"])
        self.assertNotIn("phone:", rows[0]["explanation_el"])
        self.assertFalse(any(c["kind"] == "bridge" or c["confidence"] == "επιβεβαιωμένο"
                             for c in rows))

        for inv in invs:
            main.store_investigation(dict(inv["result"], type=inv["type"], target=inv["target"],
                                          sections=[], sources=[], caveats=[]),
                                     self.cid, "unverified", "qa")
        self.assertTrue(any(p["type"] == "phone" for p in main.case_pivots(self.cid, "pending")))
        response = self.client.get(f"/api/cases/{self.cid}/report?format=dossier&lang=en")
        self.assertEqual(response.status_code, 200)
        self.assertNotIn("company: Siemens, person: Siemens", response.text)
        self.assertIn("phone: +302533662026", response.text)
