"""FIX-16 regression tests: tool-generated Greek left in English mode.

Records are inserted as older runs stored them (Greek, or English with Greek
leftovers); they are shown in English and never rewritten. Synthetic data."""
import io
import json
import os
import re
import tempfile
import unittest
import zipfile
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="osint-fix16-"))
os.environ.setdefault("AUTH_ENABLED", "true")
os.environ.setdefault("MONITORING_SCHEDULER", "false")

from fastapi.testclient import TestClient  # noqa: E402

from app import auth, db, main  # noqa: E402

TITLE = "Σελίδα δοκιμής · τελευταία προσφορά"
STAMP = "2026-12-27T10:11:12.000Z"
LABEL = "urlscan.io (δημόσια αναζήτηση)"


def record(type_, target, summary, items=(), lang="el"):
    return {"type": type_, "target": target, "lang": lang, "summary": summary,
            "sections": [{"title": "Ευρήματα", "items": list(items)}],
            "sources": [], "caveats": []}


def urlscan(head):
    return {"label": LABEL, "value": f"{head} · τελευταία: {STAMP} · "
            f"IP τότε: 203.0.113.45 · τίτλος: {TITLE}",
            "caveat": "Αναφορά, όχι επιβεβαιωμένο εύρημα: χρειάζεται "
                      "διασταύρωση και νομική βάση."}


RECORDS = (
    record("domain", "example.org", "A: — · NS: 0",
           [urlscan("3 δημόσιες σαρώσεις")]),
    # an English run stored before this fix
    record("domain", "example.net", "A: — · NS: 0",
           [urlscan("3 public scans")], lang="en"),
    record("image", "a.png", "PNG 8×8 · χωρίς GPS"),
    record("email", "a@example.org",
           "example.org · άγνωστο · MX: όχι · συνδεδεμένα social: 0"),
    record("ip", "192.0.2.5", "192.0.2.5 — τεκμηρίωσης TEST-NET-1 (RFC 5737)"
           " διεύθυνση, δεν δρομολογείται στο δημόσιο internet"),
)
TOOL_GREEK = ("τελευταία:", "IP τότε", "τίτλος:", "χωρίς GPS",
              "συνδεδεμένα social", "τεκμηρίωσης", "Καταγραφή web",
              "ΑΝΩΝΥΜΟΠΟΙΗΜΕΝΟ", "Αναφορά, όχι επιβεβαιωμένο")


class EnglishToolText(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        env = mock.patch.dict(os.environ, {
            "DATA_DIR": tempfile.mkdtemp(prefix="osint-fix16-")})
        env.start()
        cls.addClassCleanup(env.stop)
        main._rate.clear()
        db.init_db()
        auth.create_user("f16admin", "f16admin-password-123", "admin")
        cls.client = TestClient(main.app)
        cls.client.__enter__()
        cls.addClassCleanup(cls.client.__exit__, None, None, None)
        assert cls.client.post("/api/auth/login", json={
            "username": "f16admin",
            "password": "f16admin-password-123"}).status_code == 200
        cls.cid = cls.client.post(
            "/api/cases", json={"title": "fix16 case"}).json()["id"]
        with db.connect() as conn:
            for result in RECORDS:
                conn.execute(
                    "INSERT INTO investigations (case_id, target, type, "
                    "confidence, result_json, sources_json, sha256, created_by,"
                    " created_at, normalized_target) VALUES (?,?,?,?,?,?,?,?,?,?)",
                    (cls.cid, result["target"], result["type"],
                     "ανεπιβεβαίωτο", json.dumps(result, ensure_ascii=False),
                     "[]", db.canonical_hash(result), "f16admin", db.utcnow(),
                     result["target"]))
            conn.execute(
                "INSERT INTO web_evidence (case_id, url, final_url, "
                "captured_at, captured_by, html_sha256) VALUES (?,?,?,?,?,?)",
                (cls.cid, "https://example.org/", "https://example.org/",
                 db.utcnow(), "f16admin", "a" * 64))
        cls.stored = cls.snapshot()

    @classmethod
    def snapshot(cls):
        with db.connect() as conn:
            return [tuple(x) for x in conn.execute(
                "SELECT result_json, sha256 FROM investigations ORDER BY id")]

    def get(self, url):
        main._rate.clear()
        r = self.client.get(url)
        self.assertEqual(r.status_code, 200, (url, r.text[:200]))
        return r

    def assert_english(self, text, tag):
        text = text.replace(TITLE, "")  # source data stays verbatim
        for phrase in TOOL_GREEK:
            self.assertNotIn(phrase, text, (tag, phrase))

    def test_investigation_list_and_details(self):
        listed = self.get("/api/investigations?lang=en").json()
        self.assertEqual(len(listed), len(RECORDS))
        for inv in listed:
            shown = inv["result_i18n"]["en"]
            self.assert_english(json.dumps(shown, ensure_ascii=False),
                                inv["target"])
        values = json.dumps([i["result_i18n"]["en"] for i in listed],
                            ensure_ascii=False)
        self.assertEqual(values.count(
            f"3 public scans · last: {STAMP} · IP at the time: 203.0.113.45"
            f" · title: {TITLE}"), 2)

    def test_dossier_and_zip(self):
        for level in ("standard", "partial", "strict"):
            url = (f"/api/cases/{self.cid}/report?format=dossier&lang=en"
                   f"&protection={level}")
            document = self.get(url).text
            self.assert_english(document, level)
            self.assertIn("Web capture #1 page.html", document)
            with zipfile.ZipFile(io.BytesIO(self.get(
                    f"/api/cases/{self.cid}/export.zip?lang=en"
                    f"&protection={level}").content)) as z:
                self.assert_english(z.read("dossier.html").decode(), level)
        greek = self.get(f"/api/cases/{self.cid}/report?format=dossier"
                         "&lang=el&protection=partial").text
        self.assertIn("ΜΕΡΙΚΩΣ ΑΝΩΝΥΜΟΠΟΙΗΜΕΝΟ / PARTIALLY REDACTED", greek)
        self.assertIn("Καταγραφή web #1", greek)

    def test_integrity_endpoint_and_graph_relations(self):
        main._rate.clear()
        items = self.client.post(
            f"/api/cases/{self.cid}/integrity?lang=en").json()["items"]
        self.assertIn("Web capture #1 page.html", [i["label"] for i in items])
        r = self.client.post(f"/api/cases/{self.cid}/links", json={
            "source_entity": "domain:example.org",
            "target_entity": "domain:example.net", "relation": "ιδιοκτήτης"})
        self.assertEqual(r.status_code, 200, r.text)
        graph = self.get(f"/api/cases/{self.cid}/graph?lang=en").json()
        self.assertTrue(graph["edges"])
        for edge in graph["edges"]:
            self.assertIn("relation_en", edge)
            if edge["relation"] == "συνεμφάνιση σε έρευνα":
                self.assertEqual(edge["relation_en"],
                                 "co-occurrence in investigation")
        self.assertIn(("ιδιοκτήτης", "owner"),
                      [(e["relation"], e["relation_en"])
                       for e in graph["edges"]])

    def test_relation_reading(self):
        from app import correlation
        self.assertEqual(correlation.relation_en("ιδιοκτήτης"), "owner")
        self.assertEqual(correlation.relation_en("pivot"), "pivot")
        self.assertEqual(correlation.relation_en("Χώρα"), "Χώρα")

    def test_stored_records_are_not_rewritten(self):
        self.get("/api/investigations?lang=en")
        self.get(f"/api/cases/{self.cid}/report?format=dossier&lang=en")
        self.assertEqual(self.snapshot(), self.stored)


if __name__ == "__main__":
    unittest.main()
