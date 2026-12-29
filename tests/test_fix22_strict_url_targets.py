"""FIX-22: strict exports remove URL targets including the host, in every
format; partial and stored data are unchanged. Synthetic data."""
import io
import json
import os
import tempfile
import unittest
import zipfile
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="osint-fix22-"))
os.environ.setdefault("AUTH_ENABLED", "true")
os.environ.setdefault("MONITORING_SCHEDULER", "false")

from fastapi.testclient import TestClient  # noqa: E402
from pypdf import PdfReader  # noqa: E402

from app import auth, db, main  # noqa: E402
from app.redaction import Redactor  # noqa: E402

HOST = "fix22-target.example"
TARGET = f"https://www.{HOST}/path/page"
DELETED = "fix22-deleted.example"  # only its audit row is left


class StrictUrlTargets(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        env = mock.patch.dict(os.environ, {
            "DATA_DIR": tempfile.mkdtemp(prefix="osint-fix22-")})
        env.start()
        cls.addClassCleanup(env.stop)
        main._rate.clear()
        db.init_db()
        auth.create_user("f22admin", "f22admin-password-123", "admin")
        cls.client = TestClient(main.app)
        cls.client.__enter__()
        cls.addClassCleanup(cls.client.__exit__, None, None, None)
        assert cls.client.post("/api/auth/login", json={
            "username": "f22admin",
            "password": "f22admin-password-123"}).status_code == 200
        cls.cid = cls.client.post(
            "/api/cases", json={"title": "fix22 case"}).json()["id"]
        result = {"type": "url", "target": TARGET, "summary": f"{HOST}/path",
                  "sections": [], "sources": [],
                  "caveats": [f"Seen at {HOST} and www.{HOST}"],
                  "entities": [{"type": "url", "value": TARGET},
                               {"type": "domain", "value": HOST}]}
        with db.connect() as conn:
            conn.execute(
                "INSERT INTO investigations (case_id, target, type, "
                "confidence, result_json, sources_json, sha256, created_by, "
                "created_at, normalized_target) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (cls.cid, TARGET, "url", "ανεπιβεβαίωτο", json.dumps(result),
                 "[]", db.canonical_hash(result), "f22admin", db.utcnow(),
                 TARGET))
        for target in (TARGET, f"https://{DELETED}/x"):
            db.audit("f22admin", "investigation_run", case_id=cls.cid,
                     details=f"url: {target}")
        cls.stored = cls.snapshot()

    @classmethod
    def snapshot(cls):
        with db.connect() as conn:
            return [tuple(x) for x in conn.execute(
                "SELECT target, result_json, sha256 FROM investigations")]

    def outputs(self, level, lang):
        base = f"/api/cases/{self.cid}"
        urls = {f: f"{base}/report?format={f}&lang={lang}&protection={level}"
                for f in ("json", "txt", "html", "pdf", "dossier")}
        urls["zip"] = f"{base}/export.zip?lang={lang}&protection={level}"
        for f in ("stix", "csv"):
            urls[f] = f"{base}/export/{f}?protection={level}&lang={lang}"
        for name, url in urls.items():
            main._rate.clear()
            r = self.client.get(url)
            self.assertEqual(r.status_code, 200, (url, r.text[:200]))
            if name == "pdf":
                text = "".join(p.extract_text() for p in
                               PdfReader(io.BytesIO(r.content)).pages)
            elif name == "zip":
                with zipfile.ZipFile(io.BytesIO(r.content)) as z:
                    text = "".join(z.read(n).decode("utf-8", "replace")
                                   for n in z.namelist())
            else:
                text = r.text
            yield name, "".join(text.split()) if name == "pdf" else text

    def test_strict_removes_hosts_everywhere(self):
        for lang in ("en", "el"):
            for name, text in self.outputs("strict", lang):
                self.assertNotIn(HOST, text.lower(), (lang, name))
                if name not in ("stix", "csv"):  # no audit rows there
                    self.assertNotIn(DELETED, text.lower(), (lang, name))
        self.assertEqual(self.snapshot(), self.stored)

    def test_partial_unchanged(self):
        self.assertIn(HOST, dict(self.outputs("partial", "en"))["csv"])
        partial = Redactor("partial")
        partial.collect_context({"type": "url", "target": TARGET})
        self.assertEqual(partial.known_targets, {})

    def test_only_targets_not_every_link(self):
        strict = Redactor("strict")
        strict.collect_context({"type": "url", "value": "https://github.com/x"})
        self.assertEqual(strict.known_targets, {})


if __name__ == "__main__":
    unittest.main()
