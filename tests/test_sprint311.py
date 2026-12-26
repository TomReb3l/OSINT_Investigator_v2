"""v2.31.15 remaining DEMO fixes + export audit (DEMO data only)."""
import asyncio
import hashlib
import io
import json
import os
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="osint-test311-"))
os.environ["MONITORING_SCHEDULER"] = "false"

from fastapi.testclient import TestClient  # noqa: E402

from app import auth, db, entities, guide, lookups, main  # noqa: E402
from app.paths import VERSION  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
JS = (ROOT / "static" / "app.js").read_text(encoding="utf-8")
HTML = (ROOT / "static" / "index.html").read_text(encoding="utf-8")
IBAN = "GR1601101250000000012300695"


class RemainingFixes(unittest.TestCase):
    def test_null_mx_summary_and_table(self):
        async def fake_dns(domain, rtype):
            return (["0 ."] if rtype == "MX" else []), "success" if rtype == "MX" else "no-result"
        with patch.object(lookups, "dns_records_provider_status", fake_dns), \
             patch.object(lookups.modules, "allowed", return_value=False):
            result = asyncio.run(lookups.lookup_email("demo@example.com"))
        self.assertIn("MX: όχι", result["summary"])
        mx_item = next(i for i in result["sections"][0]["items"]
                       if i["label"] == "MX εγγραφές")
        self.assertIn("Καμία", mx_item["value"])
        src = (ROOT / "app" / "lookups.py").read_text(encoding="utf-8")
        self.assertIn('exchange == "."', src)  # root dot preserved

    def test_iban_in_crypto_card_and_taxid_in_person_card(self):
        result = asyncio.run(lookups.investigate(IBAN, "wallet"))
        self.assertEqual(result["type"], "iban")
        self.assertIn("DEMO IBAN", JS)
        self.assertIn("DEMO ΑΦΜ/VAT", JS)
        self.assertIn('detect_type(target) == "taxid"', 
                      (ROOT / "app" / "lookups.py").read_text(encoding="utf-8"))

    def test_demo_file_uploads_and_renders(self):
        self.assertIn('fetch("/api/file"', JS)
        self.assertIn('new File(', JS)
        self.assertIn("osint-demo.txt", JS)
        self.assertIn("+1 202-555-0123", HTML)
        self.assertNotIn('data-example="6971234567"', HTML)

    def test_counters_pivots_otx_noise(self):
        result = {"sources": ["ENS / Ethereum RPC"], "caveats": [], "sections": [
            {"title": "Ethereum", "items": [
                {"label": "ENS όνομα", "value": "Άγνωστο — δεν απάντησε",
                 "status": "unknown"}]}]}
        self.assertEqual(lookups._source_status(result)[0]["status"], "failed")
        noisy = {"summary": "", "entities": [], "sections": [
            {"title": "Social προφίλ", "items": [
                {"label": "bio", "value": "deadspace.wtf"}]}]}
        self.assertNotIn("deadspace.wtf", entities.investigation_text(noisy))
        from app import keyed_sources
        items = keyed_sources.parse_otx_general(
            {"pulse_info": {"count": 1, "pulses": [{"name": "x"}]}})
        self.assertIn("όχι pivot", items[1]["value"])


class ExportAudit(unittest.TestCase):
    def setUp(self):
        self._old = os.environ.get("DATA_DIR")
        os.environ["DATA_DIR"] = tempfile.mkdtemp(prefix="osint-s311-")
        db.init_db()
        main._rate.clear()
        auth.create_user("admin311", "admin-password-123", "admin")
        auth.create_user("inv311", "inv-password-123", "investigator")
        self.c = TestClient(main.app)
        r = self.c.post("/api/auth/login", json={
            "username": "admin311", "password": "admin-password-123"})
        self.assertEqual(r.status_code, 200, r.text)
        case = self.c.post("/api/cases", json={"title": "DEMO export"})
        self.assertEqual(case.status_code, 200, case.text)
        self.cid = case.json()["id"]
        inv = self.c.post("/api/investigate", json={
            "target": IBAN, "type": "wallet", "case_id": self.cid,
            "force": True})
        self.assertEqual(inv.status_code, 200, inv.text)
        self.iid = inv.json()["id"]

    def tearDown(self):
        if self._old is None:
            os.environ.pop("DATA_DIR", None)
        else:
            os.environ["DATA_DIR"] = self._old

    def test_case_exports_all_formats(self):
        for fmt, magic in [("html", b"<!DOCTYPE"), ("pdf", b"%PDF"),
                           ("json", b"{"), ("txt", b"OSINT"),
                           ("dossier", b"<!DOCTYPE")]:
            r = self.c.get(f"/api/cases/{self.cid}/report?format={fmt}")
            self.assertEqual(r.status_code, 200, (fmt, r.text[:200]))
            self.assertTrue(r.content.startswith(magic), fmt)
            self.assertIn(f"case-{self.cid}-", 
                          r.headers["content-disposition"])
        r = self.c.get(f"/api/cases/{self.cid}/export.zip")
        self.assertEqual(r.status_code, 200)
        z = zipfile.ZipFile(io.BytesIO(r.content))
        manifest = json.loads(z.read("manifest.json"))
        for f in manifest["files"]:
            self.assertEqual(
                f["sha256"], hashlib.sha256(z.read(f["path"])).hexdigest(),
                f["path"])
        stix = self.c.get(f"/api/cases/{self.cid}/export/stix")
        self.assertEqual(stix.json()["type"], "bundle")
        csv_r = self.c.get(f"/api/cases/{self.cid}/export/csv")
        self.assertIn("type,value", csv_r.text)
        for fmt in ("geojson", "csv"):
            r = self.c.get(f"/api/cases/{self.cid}/map/export?format={fmt}")
            self.assertEqual(r.status_code, 200, fmt)

    def test_redacted_exports_mask_iban_every_format(self):
        for fmt in ("html", "json", "txt", "dossier"):
            r = self.c.get(
                f"/api/cases/{self.cid}/report?format={fmt}&redacted=true")
            self.assertEqual(r.status_code, 200, fmt)
            self.assertNotIn(IBAN, r.text, fmt)
            self.assertIn("-redacted", r.headers["content-disposition"])
        r = self.c.get(f"/api/cases/{self.cid}/export.zip?redacted=true")
        z = zipfile.ZipFile(io.BytesIO(r.content))
        self.assertNotIn(IBAN, z.read("dossier.html").decode())
        for kind in ("stix", "csv"):
            r = self.c.get(f"/api/cases/{self.cid}/export/{kind}?redacted=true")
            self.assertNotIn(IBAN, r.text, kind)

    def test_investigation_export_and_buttons(self):
        for fmt, magic in [("html", b"<!DOCTYPE"), ("pdf", b"%PDF"),
                           ("json", b"{"), ("txt", b"OSINT")]:
            r = self.c.get(f"/api/investigations/{self.iid}/export?format={fmt}")
            self.assertEqual(r.status_code, 200, (fmt, r.text[:200]))
            self.assertTrue(r.content.startswith(magic), fmt)
            self.assertIn(f"investigation-{self.iid}.{fmt}",
                          r.headers["content-disposition"])
        r = self.c.get(
            f"/api/investigations/{self.iid}/export?format=json&redacted=true")
        self.assertNotIn(IBAN, r.text)
        self.assertIn("data-invexport", JS)

    def test_share_revoke_delete_restore(self):
        r = self.c.post(f"/api/investigations/{self.iid}/shares",
                        json={"username": "inv311", "level": "viewer"})
        self.assertEqual(r.status_code, 200, r.text)
        r = self.c.delete(f"/api/investigations/{self.iid}/shares/inv311")
        self.assertEqual(r.status_code, 200, r.text)
        r = self.c.delete(f"/api/investigations/{self.iid}")
        self.assertEqual(r.status_code, 200, r.text)
        r = self.c.post(f"/api/investigations/{self.iid}/restore")
        self.assertEqual(r.status_code, 200, r.text)

    def test_demo_file_endpoint(self):
        r = self.c.post("/api/file", files={
            "file": ("osint-demo.txt", b"OSINT Investigator DEMO file\n",
                     "text/plain")})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["type"], "file")

    def test_version_whats_new(self):
        self.assertEqual(VERSION, "2.31.22")
        for lang in ("el", "en"):
            self.assertIn("v2.31.22", str(guide.guide_view(lang)))


if __name__ == "__main__":
    unittest.main()
