"""FIX-23 regression tests: tool-generated Greek without an English companion
in English JSON output.

Stored records are Greek (or English with Greek leftovers, as older runs left
them) and are never rewritten. In ``lang=en`` every JSON export, ZIP
``report.json``/``manifest.json`` and the history/case-list APIs keep the
canonical Greek value and add ``<field>_en`` (``result_en``/``sources_en``
for stored results). Partial/strict masking applies to the new fields too.
Synthetic data only."""
import io
import json
import os
import re
import tempfile
import unittest
import zipfile
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="osint-fix23-"))
os.environ.setdefault("AUTH_ENABLED", "true")
os.environ.setdefault("MONITORING_SCHEDULER", "false")

from fastapi.testclient import TestClient  # noqa: E402

from app import auth, db, main  # noqa: E402

GREEK = re.compile(r"[\u0370-\u03ff\u1f00-\u1fff]")
TITLE = "Σελίδα δοκιμής · τελευταία προσφορά"   # source data: stays verbatim
STAMP = "2026-12-27T10:11:12.000Z"
IP = "203.0.113.45"


def record(type_, target, summary, items=(), lang="el"):
    return {"type": type_, "target": target, "lang": lang, "summary": summary,
            "sections": [{"title": "Ευρήματα", "items": list(items)}],
            "sources": [], "caveats": []}


def urlscan(head):
    return {"label": "urlscan.io (δημόσια αναζήτηση)",
            "value": f"{head} · τελευταία: {STAMP} · IP τότε: {IP} · "
                     f"τίτλος: {TITLE}",
            "caveat": "Αναφορά, όχι επιβεβαιωμένο εύρημα: χρειάζεται "
                      "διασταύρωση και νομική βάση."}


RECORDS = (
    record("domain", "example.org", "A: — · NS: 0",
           [urlscan("3 δημόσιες σαρώσεις")]),
    record("domain", "example.net", "A: — · NS: 0",
           [urlscan("3 public scans")], lang="en"),     # older English run
    record("image", "a.png", "PNG 8×8 · χωρίς GPS"),
    record("email", "a@example.org",
           "example.org · άγνωστο · MX: όχι · συνδεδεμένα social: 0"),
    record("ip", "192.0.2.5", "192.0.2.5 — τεκμηρίωσης TEST-NET-1 (RFC 5737)"
           " διεύθυνση, δεν δρομολογείται στο δημόσιο internet"),
)
AUDIT = ("υπόθεση 3 → 4", "αρχείο page.html", "συσχετίσεις: 4",
         "7/9 επιτυχείς", "example.org: χειροκίνητη καταγραφή αποτελέσματος",
         "μορφή: pdf protection=partial", "εξαγωγή ZIP υπόθεσης protection=strict")


def greek_without_companion(obj, path="", out=None):
    """Greek strings that have no English companion. ``<k>_en`` next to ``k``
    covers it; ``result_i18n.en`` is the English copy of ``result``; the
    ``_en`` values themselves must be Greek-free apart from source data."""
    out = [] if out is None else out
    if isinstance(obj, dict):
        for key, value in obj.items():
            if key == "result_i18n":
                greek_without_companion(value.get("en"), path + "/en", out)
            elif key.endswith("_en"):
                greek_without_companion(value, f"{path}/{key}", out)
            elif f"{key}_en" in obj or (key == "result" and "result_i18n" in obj):
                continue
            else:
                greek_without_companion(value, f"{path}/{key}", out)
    elif isinstance(obj, list):
        for i, value in enumerate(obj):
            greek_without_companion(value, f"{path}[{i}]", out)
    elif isinstance(obj, str) and GREEK.search(obj.replace(TITLE, "")):
        out.append((path, obj[:80]))
    return out


class EnglishJsonCompanions(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        env = mock.patch.dict(os.environ, {
            "DATA_DIR": tempfile.mkdtemp(prefix="osint-fix23-")})
        env.start()
        cls.addClassCleanup(env.stop)
        main._rate.clear()
        db.init_db()
        auth.create_user("f23admin", "f23admin-password-123", "admin")
        cls.client = TestClient(main.app)
        cls.client.__enter__()
        cls.addClassCleanup(cls.client.__exit__, None, None, None)
        assert cls.client.post("/api/auth/login", json={
            "username": "f23admin",
            "password": "f23admin-password-123"}).status_code == 200
        cls.cid = cls.client.post("/api/cases", json={
            "title": "fix23 case", "priority": "κανονική",
            "status": "ανοιχτή"}).json()["id"]
        with db.connect() as conn:
            for result in RECORDS:
                conn.execute(
                    "INSERT INTO investigations (case_id, target, type, "
                    "confidence, result_json, sources_json, sha256, created_by,"
                    " created_at, normalized_target) VALUES (?,?,?,?,?,?,?,?,?,?)",
                    (cls.cid, result["target"], result["type"],
                     "ανεπιβεβαίωτο", json.dumps(result, ensure_ascii=False),
                     json.dumps(["urlscan.io (δημόσια αναζήτηση)"],
                                ensure_ascii=False),
                     db.canonical_hash(result), "f23admin", db.utcnow(),
                     result["target"]))
        for details in AUDIT:
            db.audit("f23admin", "case_updated", case_id=cls.cid,
                     details=details)
        cls.ids = [i["id"] for i in cls.get_json(
            f"/api/investigations?lang=en&case_id={cls.cid}")]
        cls.stored = cls.snapshot()

    @classmethod
    def snapshot(cls):
        with db.connect() as conn:
            return [tuple(x) for x in conn.execute(
                "SELECT result_json, sources_json, sha256, confidence "
                "FROM investigations ORDER BY id")] + [tuple(x) for x in
                conn.execute("SELECT action, details FROM audit_log "
                             "WHERE action='case_updated' ORDER BY id")]

    @classmethod
    def get_json(cls, url):
        main._rate.clear()
        r = cls.client.get(url)
        assert r.status_code == 200, (url, r.text[:200])
        return r.json()

    def get(self, url):
        main._rate.clear()
        r = self.client.get(url)
        self.assertEqual(r.status_code, 200, (url, r.text[:200]))
        return r

    def english_outputs(self, level):
        """Every English JSON document of one protection level."""
        out = {
            "investigation json": self.get(
                f"/api/investigations/{self.ids[0]}/export?format=json"
                f"&lang=en&protection={level}").json(),
            "case json": self.get(
                f"/api/cases/{self.cid}/report?format=json&lang=en"
                f"&protection={level}").json(),
        }
        with zipfile.ZipFile(io.BytesIO(self.get(
                f"/api/cases/{self.cid}/export.zip?lang=en"
                f"&protection={level}").content)) as z:
            out["manifest"] = json.loads(z.read("manifest.json"))
            if "report.json" in z.namelist():
                out["zip report.json"] = json.loads(z.read("report.json"))
        return out

    def test_no_english_json_leaves_greek_without_a_companion(self):
        for level in ("standard", "partial", "strict"):
            for name, doc in self.english_outputs(level).items():
                self.assertEqual(greek_without_companion(doc), [],
                                 (level, name))

    def test_apis_leave_no_greek_without_a_companion(self):
        for url in (f"/api/investigations?lang=en",
                    f"/api/investigations?lang=en&case_id={self.cid}",
                    f"/api/investigations/{self.ids[0]}?lang=en",
                    "/api/cases?lang=en", f"/api/cases/{self.cid}?lang=en"):
            self.assertEqual(greek_without_companion(self.get(url).json()),
                             [], url)

    def test_canonical_greek_values_are_kept_next_to_the_companions(self):
        doc = self.get(f"/api/cases/{self.cid}/report?format=json&lang=en"
                       "&protection=standard").json()
        for inv, stored in zip(doc["investigations"], RECORDS):
            self.assertEqual(inv["confidence"], "ανεπιβεβαίωτο")
            self.assertEqual(inv["confidence_en"], "unverified")
            self.assertEqual(inv["result"], stored)
            self.assertEqual(inv["sources"], ["urlscan.io (δημόσια αναζήτηση)"])
            self.assertEqual(inv["sources_en"], ["urlscan.io (public search)"])
        by_target = {i["target"]: i for i in doc["investigations"]}
        self.assertEqual(by_target["a.png"]["result_en"]["summary"],
                         "PNG 8×8 · no GPS")
        value = by_target["example.org"]["result_en"]["sections"][0][
            "items"][0]["value"]
        self.assertEqual(
            value, f"3 public scans · last: {STAMP} · IP at the time: {IP}"
                   f" · title: {TITLE}")          # source title verbatim
        self.assertEqual(doc["case"]["priority"], "κανονική")
        self.assertEqual(doc["case"]["priority_en"], "normal")
        self.assertEqual(doc["case"]["status_en"], "open")

    def test_audit_details_have_companions_in_json_and_manifest(self):
        doc = self.get(f"/api/cases/{self.cid}/report?format=json&lang=en"
                       "&protection=standard").json()
        manifest = self.english_outputs("standard")["manifest"]
        for rows in (doc["audit_log"], manifest["audit_summary"]["audit_log"]):
            seen = {r["details"]: r["details_en"] for r in rows
                    if r["action"] == "case_updated"}
            self.assertEqual(seen["υπόθεση 3 → 4"], "case 3 → 4")
            self.assertEqual(seen["αρχείο page.html"], "file page.html")
            self.assertEqual(seen["7/9 επιτυχείς"], "7/9 succeeded")
            for greek, english in seen.items():
                self.assertFalse(GREEK.search(english), (greek, english))

    def test_old_english_run_with_greek_leftovers_is_translated(self):
        doc = self.get(f"/api/cases/{self.cid}/report?format=json&lang=en"
                       "&protection=standard").json()
        old = next(i for i in doc["investigations"]
                   if i["target"] == "example.net")
        self.assertIn("last:", json.dumps(old["result_en"]))
        self.assertNotIn("τελευταία", json.dumps(old["result_en"]))

    def test_partial_and_strict_mask_the_new_fields_too(self):
        for level in ("partial", "strict"):
            doc = self.get(f"/api/cases/{self.cid}/report?format=json&lang=en"
                           f"&protection={level}").json()
            text = json.dumps(doc, ensure_ascii=False)
            self.assertNotIn(IP, text, level)
            self.assertNotIn("192.0.2.5", text, level)
            self.assertIn("result_en", text)
            for inv in doc["investigations"]:
                self.assertNotIn(IP, json.dumps(inv["result_en"]), level)
            # stored order: the first record is the urlscan domain
            masked = json.dumps(doc["investigations"][0]["result_en"])
            self.assertIn("IP at the time: ", masked)
            if level == "strict":
                self.assertIn("[ip removed]", masked)

    def test_greek_mode_adds_no_english_fields(self):
        doc = self.get(f"/api/cases/{self.cid}/report?format=json&lang=el"
                       "&protection=standard").json()
        self.assertFalse(re.search(r'"(result|sources|confidence|details)_en"',
                                   json.dumps(doc)))
        listed = self.get("/api/investigations?lang=el").json()
        self.assertFalse(any("confidence_en" in i for i in listed))

    def test_stored_data_and_hashes_are_untouched(self):
        for level in ("standard", "partial", "strict"):
            self.english_outputs(level)
        self.get("/api/investigations?lang=en")
        self.assertEqual(self.snapshot(), self.stored)
        for inv in self.get(
                f"/api/investigations?lang=en&case_id={self.cid}").json():
            self.assertEqual(db.canonical_hash(inv["result"]), inv["sha256"])


if __name__ == "__main__":
    unittest.main()
