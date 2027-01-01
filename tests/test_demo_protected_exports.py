"""Protected DEMO exports must validate data without mistaking fixed labels for names."""
import io
import os
import tempfile
import unittest
import zipfile
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="osint-demo-export-"))
os.environ.setdefault("AUTH_ENABLED", "true")
os.environ.setdefault("MONITORING_SCHEDULER", "false")

from fastapi.testclient import TestClient  # noqa: E402
from pypdf import PdfReader  # noqa: E402

from app import auth, db, main, redaction, reports  # noqa: E402


class DemoProtectedExports(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch.dict(os.environ, {
            "DATA_DIR": tempfile.mkdtemp(prefix="osint-demo-export-")})
        patcher.start()
        self.addCleanup(patcher.stop)
        main._rate.clear()
        db.init_db()
        auth.create_user("demo-export-admin", "demo-export-password-123", "admin")
        self.client = TestClient(main.app)
        self.client.__enter__()
        self.addCleanup(self.client.__exit__, None, None, None)
        self.assertEqual(self.client.post("/api/auth/login", json={
            "username": "demo-export-admin",
            "password": "demo-export-password-123"}).status_code, 200)
        response = self.client.post("/api/cases/demo?lang=en")
        self.assertEqual(response.status_code, 200, response.text)
        self.case_id = response.json()["id"]

    def readable(self, content):
        if content.startswith(b"%PDF"):
            reader = PdfReader(io.BytesIO(content))
            return "\n".join(page.extract_text() for page in reader.pages)
        if content.startswith(b"PK"):
            with zipfile.ZipFile(io.BytesIO(content)) as archive:
                return "\n".join(self.readable(archive.read(name))
                                 for name in archive.namelist())
        return content.decode("utf-8")

    def test_all_protected_formats_mask_the_demo_person(self):
        for mode in ("partial", "strict"):
            for fmt in ("html", "json", "pdf"):
                with self.subTest(mode=mode, format=fmt):
                    main._rate.clear()
                    response = self.client.get(
                        f"/api/cases/{self.case_id}/report",
                        params={"protection": mode, "dossier": "true",
                                "format": fmt, "lang": "en"})
                    self.assertEqual(response.status_code, 200, response.text[:200]
                                     if response.status_code != 200 else "")
                    self.assertNotIn("Demo Person", self.readable(response.content))
            main._rate.clear()
            response = self.client.get(
                f"/api/cases/{self.case_id}/export.zip",
                params={"protection": mode, "lang": "en"})
            self.assertEqual(response.status_code, 200, response.text[:200]
                             if response.status_code != 200 else "")
            self.assertNotIn("Demo Person", self.readable(response.content))

    def test_fixed_label_collision_preserves_data_validation(self):
        for word in ("Demo", "Person", "Status"):
            redactor = redaction.Redactor("partial")
            redactor.collect_context({"type": "person", "target": f"{word} Samplev"})
            with self.assertRaises(redaction.RedactionValidationError):
                redactor.validate({"note": f"Met {word} Samplev"})
            with self.assertRaises(redaction.RedactionValidationError):
                reports._check_text(f"https://example.org/{word.lower()}.samplev", redactor)
            self.assertNotIn(word, redactor.redact_text(f"Met {word} Samplev"))
            redactor.validate(redactor.redact_structure({"note": f"Met {word} Samplev"}))

    def test_entity_reference_checks_the_value(self):
        redactor = redaction.Redactor("strict")
        redactor.collect_context({"type": "person", "target": "Demo Person"})
        redactor.validate({"source_entity": "person: [name removed]"})
        with self.assertRaises(redaction.RedactionValidationError):
            redactor.validate({"source_entity": "person: Demo Person"})

    def test_untyped_prefix_of_an_entity_reference_is_still_checked(self):
        redactor = redaction.Redactor("strict")
        redactor.collect_context({"type": "person", "target": "Nikos Samplev"})
        for value in ("Nikos Samplev: met", "john@example.gr: x", "fe80::1"):
            with self.subTest(value=value), \
                    self.assertRaises(redaction.RedactionValidationError):
                redactor.validate({"entity_ref": value})

    def test_demo_word_is_checked_outside_demo_cases(self):
        redactor = redaction.Redactor("strict")
        redactor.collect_context({"type": "person", "target": "John Demo"})
        with self.assertRaises(redaction.RedactionValidationError):
            reports._check_text("Met Demo yesterday", redactor)


if __name__ == "__main__":
    unittest.main()
