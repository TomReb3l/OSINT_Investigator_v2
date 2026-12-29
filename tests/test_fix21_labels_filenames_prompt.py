"""FIX-21: Homepage «τίτλος:» in English, file names that spell the target in
strict audit rows, malformed IP as username. Synthetic data."""
import json
import os
import tempfile
import unittest
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="osint-fix21-"))
os.environ.setdefault("AUTH_ENABLED", "true")
os.environ.setdefault("MONITORING_SCHEDULER", "false")

from fastapi.testclient import TestClient  # noqa: E402

from app import auth, db, i18n, main  # noqa: E402
from app.redaction import Redactor  # noqa: E402

NAME = "example_org_2026-12-27_17-29-08_8160.webp"
TITLE = "Δοκιμή τίτλος: σελίδα"


class HomepageTitle(unittest.TestCase):
    def test_old_stored_line_is_english_and_title_verbatim(self):
        for stored_lang in ("el", "en"):
            result = {"lang": stored_lang, "sections": [{"items": [{
                "label": "Αρχική σελίδα (ασφαλής λήψη)",
                "value": f"HTTP 200 · https://example.org/ · τίτλος: {TITLE}"}]}]}
            stored = json.dumps(result, ensure_ascii=False)
            shown = i18n.display_result(result, "en")
            self.assertEqual(
                shown["sections"][0]["items"][0]["value"],
                f"HTTP 200 · https://example.org/ · title: {TITLE}")
            self.assertEqual(json.dumps(result, ensure_ascii=False), stored)


class MediaNames(unittest.TestCase):
    def test_strict_removes_uploaded_file_names(self):
        r = Redactor("strict")
        for text in (f"image: {NAME}", f"{NAME} · sha256 fb41402c101b685e…",
                     NAME):
            out = r.redact_text(text)
            self.assertNotIn("example_org", out)
            self.assertIn("[file removed].webp", out)
            self.assertEqual(r.find_residuals(out), [])

    def test_tool_name_and_partial_unchanged(self):
        self.assertEqual(Redactor("strict").redact_text("#1 screenshot.png"),
                         "#1 screenshot.png")
        self.assertEqual(Redactor("partial").redact_text(NAME), NAME)


class MalformedIpAsUsername(unittest.TestCase):
    def test_rejected_before_duplicate_prompt(self):
        with mock.patch.dict(os.environ, {
                "DATA_DIR": tempfile.mkdtemp(prefix="osint-fix21-")}):
            main._rate.clear()
            db.init_db()
            auth.create_user("f21admin", "f21admin-password-123", "admin")
            with TestClient(main.app) as c:
                self.assertEqual(c.post("/api/auth/login", json={
                    "username": "f21admin",
                    "password": "f21admin-password-123"}).status_code, 200)
                bad = "999.999.999.999"
                with db.connect() as conn:  # accepted by an older version
                    conn.execute(
                        "INSERT INTO investigations (target, type, confidence, "
                        "result_json, sources_json, sha256, created_by, "
                        "created_at, normalized_target) "
                        "VALUES (?,?,?,?,?,?,?,?,?)",
                        (bad, "username", "ανεπιβεβαίωτο", "{}", "[]", "a" * 64,
                         "f21admin", db.utcnow(), bad))
                for target in (bad, "@" + bad):
                    r = c.post("/api/investigate", json={
                        "target": target, "type": "username", "lang": "en"})
                    self.assertEqual(r.status_code, 400, r.text)
                    self.assertIn("IPv4", r.json()["detail"])
                self.assertFalse(c.get("/api/duplicate", params={
                    "target": bad, "type": "username"}).json()["duplicate"])


if __name__ == "__main__":
    unittest.main()
