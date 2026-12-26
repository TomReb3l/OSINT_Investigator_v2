"""Quick search + vehicle plate/VIN tests (v2.5.0). Network mocked."""
import asyncio
import json
import os
import re
import tempfile
import unittest
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="osint-test250-"))
os.environ.setdefault("AUTH_ENABLED", "true")

from fastapi.testclient import TestClient  # noqa: E402

from app import db, entities, lookups, main, plate, reports  # noqa: E402


class PlateUnitTests(unittest.TestCase):
    def test_greek_plate_normalisation_greek_letters(self):
        parsed = plate.normalize_plate("ΙΥΑ 1234")
        self.assertEqual(parsed["canonical"], "GR:IYA1234")
        self.assertEqual(parsed["display"], "IYA-1234")
        self.assertEqual(plate.normalize_plate("iya-1234")["canonical"],
                         "GR:IYA1234")
        self.assertEqual(entities.normalize_target("plate", "ΙΥΑ-1234"),
                         "GR:IYA1234")

    def test_detection(self):
        self.assertEqual(lookups.detect_type("ΙΥΑ-1234"), "plate")
        self.assertEqual(lookups.detect_type("AB12CDE"), "plate")
        self.assertEqual(lookups.detect_type("NL:69VPF3"), "plate")
        self.assertEqual(lookups.detect_type("1HGCM82633A004352"), "vin")

    def test_gr_region_indication(self):
        self.assertEqual(plate.gr_region("IYA1234"), "Αθήνα")
        self.assertEqual(plate.gr_region("NAB1234"), "Θεσσαλονίκη")

    def test_gr_lookup_opencar_manual_flow(self):
        result = asyncio.run(lookups.investigate("ΙΥΑ-1234", "plate"))
        self.assertEqual(result["target"], "GR:IYA1234")
        self.assertEqual(result["opencar"]["plate"], "IYA1234")
        text = json.dumps({k: v for k, v in result.items() if k != 'result_i18n'}, ensure_ascii=False)
        self.assertIn("opencar.data.gov.gr", text)
        self.assertIn("δεν ταυτοποιεί ιδιοκτήτη", text)
        self.assertIn("χειροκίνητα", text)

    def test_gr_lookup_en_no_greek(self):
        result = asyncio.run(lookups.investigate("IYA1234", "plate", lang="en"))
        text = json.dumps({k: v for k, v in result.items() if k != 'result_i18n'}, ensure_ascii=False)
        self.assertIsNone(re.search(r"[Ͱ-Ͽ]", text), text[:600])

    def test_nl_rdw_mocked(self):
        async def fake_rdw(p):
            return ([{"label": "Κατασκευαστής", "value": "NISSAN",
                      "status": "found"}], [])
        with mock.patch.object(plate, "_rdw_lookup", fake_rdw):
            result = asyncio.run(plate.lookup_plate("69VPF3", "NL"))
        self.assertIn("RDW", result["summary"])
        self.assertIn("NISSAN", json.dumps(result, ensure_ascii=False))

    def test_de_no_public_source_honest(self):
        result = asyncio.run(plate.lookup_plate("MAB1234", "DE"))
        text = json.dumps({k: v for k, v in result.items() if k != 'result_i18n'}, ensure_ascii=False)
        self.assertIn("δεν υπάρχει δημόσια αναζήτηση", text)

    def test_gb_link_only_key_note(self):
        result = asyncio.run(plate.lookup_plate("AB12CDE", "GB"))
        text = json.dumps({k: v for k, v in result.items() if k != 'result_i18n'}, ensure_ascii=False)
        self.assertIn("gov.uk", text)
        self.assertIn("κλειδί", text)

    def test_vin_check_digit(self):
        self.assertTrue(plate.vin_check_digit_valid("1HGCM82633A004352"))

    def test_redaction_masks_plate_and_vin(self):
        masked = reports.mask_identifiers(
            "plate GR:IYA1234 and IYA-1234 vin 1HGCM82633A004352")
        self.assertNotIn("IYA1234", masked)
        self.assertNotIn("IYA-1234", masked)
        self.assertNotIn("1HGCM82633A004352", masked)

    def test_entity_extraction_plate_vin(self):
        found = entities.extract_entities(
            "όχημα ΙΥΑ-1234 με VIN 1HGCM82633A004352")
        types = {(e["type"], e["normalized"]) for e in found}
        self.assertIn(("plate", "GR:IYA1234"), types)
        self.assertIn(("vin", "1HGCM82633A004352"), types)


class QuickSearchApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        db.init_db()
        cls.client = TestClient(main.app)
        cls.client.post("/api/auth/setup", json={
            "username": "admin", "password": "test-password-123"})
        r = cls.client.post("/api/auth/login", json={
            "username": "admin", "password": "test-password-123"})
        assert r.status_code == 200, r.text

    def _counts(self):
        with db.connect() as conn:
            inv = conn.execute(
                "SELECT COUNT(*) c FROM investigations").fetchone()["c"]
            cases = conn.execute(
                "SELECT COUNT(*) c FROM cases").fetchone()["c"]
        return inv, cases

    def test_quick_is_ephemeral_and_audit_type_only(self):
        before = self._counts()
        r = self.client.post("/api/quick", json={
            "target": "ΙΥΑ-1234", "type": "plate", "country": "GR"})
        self.assertEqual(r.status_code, 200, r.text)
        data = r.json()
        self.assertTrue(data["ephemeral"])
        self.assertIsNone(data["id"])
        self.assertEqual(self._counts(), before)
        with db.connect() as conn:
            row = conn.execute(
                "SELECT details FROM audit_log WHERE action='quick_search' "
                "ORDER BY id DESC LIMIT 1").fetchone()
        self.assertEqual(row["details"], "type=plate")
        self.assertNotIn("IYA", row["details"])

    def test_quick_save_to_new_case_with_opencar_manual(self):
        r = self.client.post("/api/quick/save", json={
            "target": "IYA1234", "type": "plate", "country": "GR",
            "new_case_title": "Δοκιμή πινακίδας",
            "manual_checks": [{
                "source": "OpenCar (opencar.data.gov.gr)",
                "vehicle_status": "σε κίνηση", "insured": "ασφαλισμένο",
                "make": "Toyota", "vin": "1HGCM82633A004352"}]})
        self.assertEqual(r.status_code, 200, r.text)
        inv = r.json()
        self.assertTrue(inv["id"])
        self.assertTrue(inv["case_id"])
        self.assertTrue(inv["sha256"])
        self.assertEqual(inv["manual_checks"][0]["vehicle_status"], "σε κίνηση")
        # VIN pivot created in the case.
        with db.connect() as conn:
            pivot = conn.execute(
                "SELECT * FROM pivots WHERE case_id=? AND type='vin'",
                (inv["case_id"],)).fetchone()
        self.assertIsNotNone(pivot)

    def test_plate_investigate_duplicate_and_bulk(self):
        case = self.client.post("/api/cases", json={
            "title": "Υπόθεση πινακίδας"}).json()
        body = {"target": "NAB-5678", "type": "plate", "country": "GR",
                "case_id": case["id"]}
        r1 = self.client.post("/api/investigate", json=body)
        self.assertEqual(r1.status_code, 200, r1.text)
        r2 = self.client.post("/api/investigate", json=body)
        self.assertEqual(r2.status_code, 409)
        bulk = self.client.post("/api/bulk", json={
            "text": "NAB5678,plate\n69VPF3,plate", "case_id": case["id"]})
        self.assertEqual(bulk.status_code, 200, bulk.text)
        self.assertGreaterEqual(bulk.json()["duplicates"], 1)


if __name__ == "__main__":
    unittest.main()
