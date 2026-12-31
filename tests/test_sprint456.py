"""Sprint 4+5+6 + taxid tests (v2.4.0). Network is mocked throughout."""
import io
import json
import os
import sqlite3
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="osint-test456-"))
os.environ.setdefault("AUTH_ENABLED", "true")

from fastapi.testclient import TestClient  # noqa: E402

from app import db, entities, lookups, main, registry, reports  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


def afm_with_check(first8: str) -> str:
    weights = [256, 128, 64, 32, 16, 8, 4, 2]
    total = sum(int(d) * w for d, w in zip(first8, weights))
    return first8 + str((total % 11) % 10)


class TaxidUnitTests(unittest.TestCase):
    def test_afm_check_digit(self):
        good = afm_with_check("12345678")
        self.assertTrue(registry.afm_check_digit_valid(good))
        bad = good[:8] + str((int(good[8]) + 1) % 10)
        self.assertFalse(registry.afm_check_digit_valid(bad))

    def test_bare_nine_digit_detection_requires_check_digit(self):
        good = afm_with_check("98765432")
        self.assertEqual(lookups.detect_type(good), "taxid")
        bad = good[:8] + str((int(good[8]) + 1) % 10)
        self.assertNotEqual(lookups.detect_type(bad), "taxid")

    def test_el_gr_canonicalisation(self):
        good = afm_with_check("12345678")
        self.assertEqual(entities.normalize_target("taxid", "GR" + good),
                         entities.normalize_target("taxid", "EL" + good))
        self.assertEqual(entities.normalize_target("taxid", good), "EL" + good)

    def test_vies_parse_states(self):
        valid = registry.parse_vies_response(
            {"valid": True, "name": "ACME SA", "address": "ATHENS",
             "requestDate": "2026-12-18"})
        self.assertEqual(valid["state"], "valid")
        self.assertEqual(valid["name"], "ACME SA")
        invalid = registry.parse_vies_response({"valid": False})
        self.assertEqual(invalid["state"], "invalid")
        for err in ("MS_UNAVAILABLE", "TIMEOUT", "SERVICE_UNAVAILABLE"):
            unknown = registry.parse_vies_response({"userError": err})
            self.assertEqual(unknown["state"], "unknown", err)
        not_shared = registry.parse_vies_response(
            {"valid": True, "name": "---", "address": "---"})
        self.assertEqual(not_shared["name"], "")
        self.assertEqual(not_shared["address"], "")

    def test_vies_timeout_is_unknown_never_invalid(self):
        import asyncio
        import httpx

        class TimeoutClient:
            async def post(self, *a, **k):
                raise httpx.TimeoutException("boom")

        result = asyncio.run(registry.vies_check("EL", "123456789",
                                                 client=TimeoutClient()))
        self.assertEqual(result["state"], "unknown")

    def test_invalid_afm_never_queries_vies(self):
        import asyncio
        good = afm_with_check("12345678")
        bad = good[:8] + str((int(good[8]) + 1) % 10)
        with mock.patch.object(registry, "vies_check",
                               side_effect=AssertionError("VIES called")):
            result = asyncio.run(registry.lookup_taxid("EL" + bad))
        self.assertIn("μη έγκυρο", result["summary"])

    def test_non_eu_format_only(self):
        import asyncio
        result = asyncio.run(registry.lookup_taxid("12-3456789"))
        self.assertIn("μορφή", result["summary"])
        text = json.dumps({k: v for k, v in result.items() if k != 'result_i18n'}, ensure_ascii=False)
        self.assertIn("δεν υπάρχει δημόσιο μητρώο", text)


class ForitotitaTests(unittest.TestCase):
    def test_greek_phone_recommendation(self):
        import asyncio
        result = asyncio.run(lookups.investigate("6971234567", "phone"))
        self.assertEqual(result["foritotita"]["national"], "6971234567")
        self.assertEqual(result["foritotita"]["url"],
                         "https://www.foritotita.gr/?page_id=362")
        text = json.dumps({k: v for k, v in result.items() if k != 'result_i18n'}, ensure_ascii=False)
        self.assertIn("Αρχική εκχώρηση (ένδειξη από πρόθεμα)", text)
        self.assertIn("CAPTCHA", text)

    def test_phone_en_no_greek(self):
        import asyncio
        import re
        result = asyncio.run(lookups.investigate("6971234567", "phone", lang="en"))
        text = json.dumps({k: v for k, v in result.items() if k != 'result_i18n'}, ensure_ascii=False)
        self.assertIsNone(re.search(r"[Ͱ-Ͽ]", text), text[:400])


class RedactionTests(unittest.TestCase):
    def test_mask_identifiers(self):
        sha = "a" * 64
        text = (f"tel 6971234567 mail john.doe@example.gr "
                f"iban GR1601101250000000012300695 afm EL123456789 "
                f"eth 0xde0B295669a9FD93d5F28D9Ec85E40f4cb697BAe "
                f"sha {sha} date 2026-12-18")
        masked = reports.mask_identifiers(text)
        for secret in ("6971234567", "john.doe@", "GR1601101250000000012300695",
                       "EL123456789", "0xde0B295669a9FD93d5F28D9Ec85E40f4cb697BAe"):
            self.assertNotIn(secret, masked)
        self.assertIn(sha, masked)
        self.assertIn("2026-12-18", masked)


class DeploymentFileTests(unittest.TestCase):
    def test_dockerfile_healthcheck_uses_port(self):
        text = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("os.environ.get('PORT'", text)
        self.assertNotIn("127.0.0.1:3000/api/health", text)

    def test_no_default_credentials(self):
        for name in ("docker-compose.yml", ".env.example", "render.yaml"):
            self.assertNotIn("change-me", (ROOT / name).read_text(encoding="utf-8"), name)

    def test_render_blueprint(self):
        text = (ROOT / "render.yaml").read_text(encoding="utf-8")
        self.assertIn("healthCheckPath: /api/health", text)
        self.assertIn("mountPath: /data", text)
        self.assertIn("DATA_DIR", text)
        self.assertIn("sync: false", text)
        try:
            import yaml
        except ImportError:
            self.skipTest("PyYAML not installed")
        doc = yaml.safe_load(text)
        svc = doc["services"][0]
        self.assertEqual(svc["disk"]["mountPath"], "/data")


class ApiFlowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Own empty user database: /api/auth/setup below only works on an
        # empty users table, so this class must not depend on which module
        # ran before it (e.g. test_sprint20 creates users in the shared DB).
        env = mock.patch.dict(os.environ, {
            "DATA_DIR": tempfile.mkdtemp(prefix="osint-test456-api-"),
            "AUTH_ENABLED": "true"})
        env.start()
        cls.addClassCleanup(env.stop)
        db.init_db()
        cls.client = TestClient(main.app)
        cls.client.__enter__()
        cls.client.post("/api/auth/setup",
                        json={"username": "admin",
                              "password": "test-password-123"})
        login = cls.client.post("/api/auth/login",
                                json={"username": "admin",
                                      "password": "test-password-123"})
        assert login.status_code == 200, login.text

    @classmethod
    def tearDownClass(cls):
        cls.client.__exit__(None, None, None)

    def _case(self, title):
        r = self.client.post("/api/cases", json={
            "title": title, "priority": "υψηλή",
            "investigator_name": "Test Investigator",
            "investigator_unit": "Unit", "executive_summary": "Summary."})
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()["id"]

    def test_duplicate_manual_star_dossier_redacted_zip_integrity(self):
        case_id = self._case("Sprint456 case")
        inv = self.client.post("/api/investigate", json={
            "target": "6971234567", "case_id": case_id})
        self.assertEqual(inv.status_code, 200, inv.text)
        inv_id = inv.json()["id"]
        self.assertEqual(inv.json()["result"]["foritotita"]["national"],
                         "6971234567")

        dup = self.client.post("/api/investigate", json={
            "target": "+30 697 123 4567", "case_id": case_id})
        self.assertEqual(dup.status_code, 409, dup.text)
        self.assertEqual(dup.json()["existing"]["id"], inv_id)

        forced = self.client.post("/api/investigate", json={
            "target": "6971234567", "case_id": case_id, "force": True})
        self.assertEqual(forced.status_code, 200, forced.text)

        self.client.post(
            f"/api/investigations/{forced.json()['id']}/manual-checks",
            json={"portability_provider": "Vodafone", "ported": "yes"})
        mc = self.client.post(f"/api/investigations/{inv_id}/manual-checks",
                              json={"portability_provider": "Vodafone",
                                    "original_provider": "Cosmote",
                                    "ported": "yes",
                                    "checked_date": "2026-12-18"})
        self.assertEqual(mc.status_code, 200, mc.text)

        detail = self.client.get(f"/api/investigations/{inv_id}").json()
        section = detail["result"]["sections"][0]
        item = section["items"][0]
        star = self.client.put(f"/api/investigations/{inv_id}/star",
                               json={"label": item["label"],
                                     "value": item["value"], "starred": True})
        self.assertEqual(star.status_code, 200, star.text)

        pin = self.client.put(f"/api/investigations/{inv_id}/pin",
                              json={"value": True})
        self.assertTrue(pin.json()["pinned"])

        integrity = self.client.post(f"/api/cases/{case_id}/integrity")
        self.assertEqual(integrity.status_code, 200, integrity.text)
        self.assertTrue(integrity.json()["ok"], integrity.text)

        checklist = self.client.get(f"/api/cases/{case_id}/checklist?lang=el").json()
        self.assertEqual(len(checklist["items"]), 8)
        for item in checklist["items"]:
            self.assertRegex(item["label"], "[Α-Ωα-ω]")
        done = {i["key"]: i["done"] for i in checklist["items"]}
        self.assertTrue(done["foritotita"])
        self.assertTrue(done["findings"])

        dossier = self.client.get(
            f"/api/cases/{case_id}/report?format=dossier&lang=el")
        self.assertEqual(dossier.status_code, 200)
        for needle in ("Φάκελος υπόθεσης", "Εκτελεστική σύνοψη",
                       "Βασικά ευρήματα", "Δήλωση ερευνητή", "Vodafone"):
            self.assertIn(needle, dossier.text)

        redacted = self.client.get(
            f"/api/cases/{case_id}/export.zip?redacted=true&lang=el")
        self.assertEqual(redacted.status_code, 200)
        with zipfile.ZipFile(io.BytesIO(redacted.content)) as zf:
            names = zf.namelist()
            self.assertEqual(sorted(names), ["dossier.html", "manifest.json"])
            blob = b"".join(zf.read(n) for n in names).decode()
        self.assertNotIn("6971234567", blob)
        self.assertIn("ΑΝΩΝΥΜΟΠΟΙΗΜΕΝΟ", blob)

    def test_watch_recheck_diff_and_original_unchanged(self):
        case_id = self._case("Watch case")
        inv = self.client.post("/api/investigate", json={
            "target": "GR1601101250000000012300695", "case_id": case_id})
        inv_id = inv.json()["id"]
        original_sha = inv.json()["sha256"]
        self.client.put(f"/api/investigations/{inv_id}/watch",
                        json={"value": True})

        async def changed(target, type_=None, lang="el", profile=None):
            return {"target": target, "type": "iban", "summary": "changed",
                    "sections": [{"title": "IBAN", "items": [
                        {"label": "Τράπεζα", "value": "Άλλη Τράπεζα"}],
                        "links": []}],
                    "caveats": [], "sources": [], "entities": []}

        with mock.patch.object(main.lookups, "investigate", changed):
            r = self.client.post(f"/api/investigations/{inv_id}/recheck")
        self.assertEqual(r.status_code, 200, r.text)
        self.assertTrue(r.json()["changed"])
        detail = self.client.get(f"/api/investigations/{inv_id}").json()
        self.assertEqual(detail["sha256"], original_sha)
        self.assertEqual(len(detail["watch_history"]), 1)

    def test_bulk_dedupe(self):
        case_id = self._case("Bulk case")
        r = self.client.post("/api/bulk", json={
            "text": "GR1601101250000000012300695\nGR1601101250000000012300695",
            "case_id": case_id})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["duplicates"], 1)
        self.assertEqual(r.json()["succeeded"], 1)

    def test_hash_lookup_and_file_match(self):
        case_id = self._case("Hash case")
        up = self.client.post(
            "/api/file",
            files={"file": ("note.txt", b"hello evidence", "text/plain")},
            data={"case_id": str(case_id)})
        self.assertEqual(up.status_code, 200, up.text)
        import hashlib
        digest = hashlib.sha256(b"hello evidence").hexdigest()
        inv = self.client.post("/api/investigate", json={
            "target": digest, "case_id": case_id})
        self.assertEqual(inv.status_code, 200, inv.text)
        self.assertEqual(inv.json()["type"], "hash")
        self.assertTrue(inv.json()["hash_matches"])

    def test_deep_pivot_confirmation(self):
        case_id = self._case("Deep pivot case")
        plan = self.client.post(f"/api/cases/{case_id}/deep-pivot",
                                json={"confirm_count": -1})
        self.assertEqual(plan.status_code, 200, plan.text)
        self.assertTrue(plan.json()["needs_confirmation"])


class MigrationTests(unittest.TestCase):
    def test_additive_migration_preserves_rows(self):
        tmp = tempfile.mkdtemp(prefix="osint-migration-")
        path = Path(tmp) / "osint.db"
        conn = sqlite3.connect(path)
        conn.executescript("""
            CREATE TABLE cases (id INTEGER PRIMARY KEY, title TEXT,
                reference TEXT DEFAULT '', legal_basis TEXT DEFAULT '',
                description TEXT DEFAULT '', status TEXT DEFAULT 'ανοικτή',
                created_at TEXT, created_by TEXT);
            CREATE TABLE investigations (id INTEGER PRIMARY KEY,
                case_id INTEGER, type TEXT, target TEXT, normalized TEXT,
                result_json TEXT, sources_json TEXT DEFAULT '[]',
                confidence TEXT DEFAULT 'ανεπιβεβαίωτο', sha256 TEXT,
                created_at TEXT, created_by TEXT);
            INSERT INTO cases VALUES (1,'Old case','','','','ανοικτή',
                '2026-12-17T00:00:00Z','admin');
            INSERT INTO investigations VALUES (1,1,'iban','GR16','GR16',
                '{"summary":"old"}','[]','πιθανό','deadbeef',
                '2026-12-17T00:00:00Z','admin');
        """)
        conn.commit()
        conn.close()
        with mock.patch.dict(os.environ, {"DATA_DIR": tmp}):
            db.init_db()
            with db.connect() as c:
                row = c.execute("SELECT sha256, pinned, watched FROM "
                                "investigations WHERE id=1").fetchone()
                case = c.execute("SELECT priority FROM cases WHERE id=1").fetchone()
                watch = c.execute("SELECT name FROM sqlite_master WHERE "
                                  "type='table' AND name='watch_checks'").fetchone()
        self.assertEqual(row["sha256"], "deadbeef")
        self.assertEqual(row["pinned"], 0)
        self.assertEqual(case["priority"], "κανονική")
        self.assertIsNotNone(watch)


if __name__ == "__main__":
    unittest.main()
