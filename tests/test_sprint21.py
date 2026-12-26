"""v2.21.0 strict investigator privacy, sharing, clear-all."""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="osint-test21-"))
os.environ.setdefault("AUTH_ENABLED", "true")
os.environ["MONITORING_SCHEDULER"] = "false"

from fastapi.testclient import TestClient  # noqa: E402

from app import auth, db, guide, main, privacy  # noqa: E402
from app.paths import VERSION  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
SECRET = "secret-target-a.example"


def _result(target):
    return {"target": target, "type": "domain", "summary": f"summary {target}",
            "sections": [], "caveats": [], "sources": [],
            "entities": [{"type": "domain", "value": target}]}


class Base(unittest.TestCase):
    def setUp(self):
        self._old = os.environ.get("DATA_DIR")
        self.tmp = tempfile.mkdtemp(prefix="osint-sprint21-")
        os.environ["DATA_DIR"] = self.tmp
        db.init_db()
        main._rate.clear()
        for name, role in (("admin21", "admin"), ("invA", "investigator"),
                           ("invB", "investigator"), ("view21", "viewer")):
            auth.create_user(name, f"{name}-password-123", role)
        self.case_a = self._case("Υπόθεση Α μυστική", "invA")
        self.case_b = self._case("Υπόθεση Β", "invB")
        self.inv_case = self._inv(self.case_a, SECRET, "invA")
        self.inv_free = self._inv(None, "free-a.example", "invA")
        self.inv_b = self._inv(self.case_b, "b.example", "invB")
        now = db.utcnow()
        with db.connect() as conn:
            conn.execute(
                "INSERT INTO notes (case_id, investigation_id, title, body,"
                " author, created_at, updated_at) VALUES (?,?,?,?,?,?,?)",
                (self.case_a, self.inv_case, "σημείωση Α", "μυστική σημείωση",
                 "invA", now, now))
            cur = conn.execute(
                "INSERT INTO web_evidence (case_id, url, final_url, title,"
                " captured_by, captured_at) VALUES (?,?,?,?,?,?)",
                (self.case_a, f"https://{SECRET}/", f"https://{SECRET}/",
                 "evidence A", "invA", now))
            self.evidence_a = cur.lastrowid
            cur = conn.execute(
                "INSERT INTO pivots (case_id, source_investigation_id,"
                " source_entity, type, value, normalized, status,"
                " created_by, created_at, updated_at)"
                " VALUES (?,?,?,?,?,?,'pending',?,?,?)",
                (self.case_a, self.inv_case, f"domain:{SECRET}", "email",
                 "x@secret-target-a.example", "x@secret-target-a.example",
                 "invA", now, now))
            self.pivot_a = cur.lastrowid
            conn.execute(
                "INSERT INTO entity_tags (kind, ref_id, name, color,"
                " created_by, created_at) VALUES ('investigation',?,"
                "'secret-tag-a','red','invA',?)", (self.inv_case, now))
        db.audit("invA", "investigation_run", case_id=self.case_a,
                 investigation_id=self.inv_case,
                 details=f"domain: {SECRET}")

    def tearDown(self):
        if self._old is None:
            os.environ.pop("DATA_DIR", None)
        else:
            os.environ["DATA_DIR"] = self._old

    def _case(self, title, owner, demo=0):
        now = db.utcnow()
        with db.connect() as conn:
            cur = conn.execute(
                "INSERT INTO cases (title, created_by, created_at,"
                " updated_at, is_demo) VALUES (?,?,?,?,?)",
                (title, owner, now, now, demo))
            return cur.lastrowid

    def _inv(self, case_id, target, owner):
        result = _result(target)
        with db.connect() as conn:
            cur = conn.execute(
                "INSERT INTO investigations (case_id, target, type,"
                " result_json, sources_json, sha256, created_by,"
                " created_at, normalized_target, watched)"
                " VALUES (?,?,?,?,?,?,?,?,?,1)",
                (case_id, target, "domain",
                 json.dumps(result, ensure_ascii=False), "[]",
                 db.canonical_hash(result), owner, db.utcnow(), target))
            return cur.lastrowid

    def client(self, name):
        c = TestClient(main.app)
        r = c.post("/api/auth/login",
                   json={"username": name,
                         "password": f"{name}-password-123"})
        self.assertEqual(r.status_code, 200, r.text)
        return c


class StrictPrivacy(Base):
    def test_other_investigator_sees_nothing(self):
        b = self.client("invB")
        self.assertNotIn(self.case_a,
                         [c["id"] for c in b.get("/api/cases").json()])
        for url in (f"/api/cases/{self.case_a}",
                    f"/api/investigations/{self.inv_case}",
                    f"/api/investigations/{self.inv_free}",
                    f"/api/evidence/{self.evidence_a}",
                    f"/api/cases/{self.case_a}/graph",
                    f"/api/cases/{self.case_a}/correlations",
                    f"/api/cases/{self.case_a}/guidance",
                    f"/api/cases/{self.case_a}/map",
                    f"/api/cases/{self.case_a}/timeline",
                    f"/api/cases/{self.case_a}/gallery",
                    f"/api/cases/{self.case_a}/report",
                    f"/api/cases/{self.case_a}/export.zip",
                    f"/api/cases/{self.case_a}/export/stix",
                    f"/api/cases/{self.case_a}/export/csv",
                    f"/api/cases/{self.case_a}/members",
                    f"/api/audit?case_id={self.case_a}"):
            self.assertEqual(b.get(url).status_code, 403, url)
        invs = b.get("/api/investigations").json()
        self.assertEqual([i["id"] for i in invs], [self.inv_b])
        self.assertNotIn(SECRET, b.get("/api/notes").text)
        self.assertNotIn(SECRET, b.get("/api/evidence").text)
        self.assertNotIn(SECRET, b.get("/api/pivots?all_cases=true").text)
        self.assertNotIn(SECRET, b.get("/api/pivots").text)
        self.assertEqual(
            b.get("/api/search", params={"q": SECRET}).json()["total"], 0)
        self.assertEqual(
            b.get("/api/palette", params={"q": SECRET}).json()["results"],
            [])
        self.assertNotIn(SECRET, b.get("/api/dashboard").text)
        self.assertNotIn(SECRET, b.get("/api/audit").text)
        self.assertNotIn("secret-tag-a", b.get("/api/tags").text)
        dup = b.get("/api/duplicate",
                    params={"target": "free-a.example", "type": "domain"})
        self.assertFalse(dup.json()["duplicate"])
        self.assertEqual(dup.json()["seen_before"], [])
        # write attempts denied
        self.assertEqual(
            b.put(f"/api/investigations/{self.inv_free}/pin",
                  json={"value": True}).status_code, 403)
        self.assertEqual(
            b.delete(f"/api/investigations/{self.inv_free}").status_code,
            403)
        self.assertEqual(
            b.post(f"/api/pivots/{self.pivot_a}/dismiss").status_code, 403)

    def test_owner_and_admin_see(self):
        a = self.client("invA")
        self.assertEqual(
            a.get(f"/api/investigations/{self.inv_free}").status_code, 200)
        self.assertIn(self.case_a,
                      [c["id"] for c in a.get("/api/cases").json()])
        admin = self.client("admin21")
        ids = [i["id"] for i in admin.get("/api/investigations").json()]
        self.assertTrue({self.inv_case, self.inv_free, self.inv_b} <= set(ids))
        self.assertEqual(
            admin.get(f"/api/cases/{self.case_a}").status_code, 200)

    def test_demo_admin_or_share_only(self):
        demo = self._case("DEMO case", "invA", demo=1)
        inv_demo = self._inv(demo, "demo.example", "invA")
        a = self.client("invA")
        self.assertEqual(a.get(f"/api/cases/{demo}").status_code, 403)
        self.assertEqual(
            a.get(f"/api/investigations/{inv_demo}").status_code, 403)
        admin = self.client("admin21")
        r = admin.post(f"/api/cases/{demo}/members",
                       json={"username": "invA", "role": "viewer"})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(a.get(f"/api/cases/{demo}").status_code, 200)


class Sharing(Base):
    def test_share_investigation_view_edit_revoke(self):
        a, b = self.client("invA"), self.client("invB")
        r = a.post(f"/api/investigations/{self.inv_free}/shares",
                   json={"username": "invB", "level": "viewer"})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(
            b.get(f"/api/investigations/{self.inv_free}").status_code, 200)
        self.assertIn(self.inv_free,
                      [i["id"] for i in b.get("/api/investigations").json()])
        # only that investigation, not the case/other work
        self.assertEqual(b.get(f"/api/cases/{self.case_a}").status_code, 403)
        self.assertEqual(
            b.get(f"/api/investigations/{self.inv_case}").status_code, 403)
        # viewer level: no writes, no re-share
        self.assertEqual(
            b.put(f"/api/investigations/{self.inv_free}/pin",
                  json={"value": True}).status_code, 403)
        self.assertEqual(
            b.post(f"/api/investigations/{self.inv_free}/shares",
                   json={"username": "view21", "level": "viewer"}
                   ).status_code, 403)
        notifs = b.get("/api/notifications").json()["notifications"]
        share = [n for n in notifs if n["kind"] == "investigation_shared"]
        self.assertTrue(share)
        self.assertNotIn("free-a.example", json.dumps(share))
        # upgrade to editor, then revoke
        a.post(f"/api/investigations/{self.inv_free}/shares",
               json={"username": "invB", "level": "editor"})
        self.assertEqual(
            b.put(f"/api/investigations/{self.inv_free}/pin",
                  json={"value": True}).status_code, 200)
        r = a.delete(f"/api/investigations/{self.inv_free}/shares/invB")
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(
            b.get(f"/api/investigations/{self.inv_free}").status_code, 403)

    def test_share_case_and_viewer_readonly(self):
        a, b, v = (self.client("invA"), self.client("invB"),
                   self.client("view21"))
        r = a.post(f"/api/cases/{self.case_a}/members",
                   json={"username": "invB", "role": "viewer"})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertTrue(r.json()["restricted"])
        detail = b.get(f"/api/cases/{self.case_a}")
        self.assertEqual(detail.status_code, 200)
        self.assertIn(self.inv_case,
                      [i["id"] for i in detail.json()["investigations"]])
        self.assertEqual(
            b.post(f"/api/cases/{self.case_a}/checklist",
                   json={"label": "x"}).status_code, 403)
        notifs = b.get("/api/notifications").json()["notifications"]
        self.assertNotIn("Υπόθεση Α μυστική", json.dumps(notifs,
                                                         ensure_ascii=False))
        a.delete(f"/api/cases/{self.case_a}/members/invB")
        self.assertEqual(b.get(f"/api/cases/{self.case_a}").status_code, 403)
        # global viewer shared investigation: read only
        a.post(f"/api/investigations/{self.inv_free}/shares",
               json={"username": "view21", "level": "editor"})
        self.assertEqual(
            v.get(f"/api/investigations/{self.inv_free}").status_code, 200)
        self.assertEqual(
            v.put(f"/api/investigations/{self.inv_free}/pin",
                  json={"value": True}).status_code, 403)

    def test_watch_notifications_only_entitled(self):
        from app import monitoring
        inv = {"id": self.inv_free, "case_id": None, "type": "domain",
               "target": "free-a.example", "created_by": "invA"}
        diff = [{"field": "summary", "old": "a", "new": "b"}]
        with db.connect() as conn:
            cur = conn.execute(
                "INSERT INTO watch_checks (investigation_id, case_id,"
                " checked_at, checked_by, changed, diff_json, summary)"
                " VALUES (?,?,?,?,1,'[]','x')",
                (self.inv_free, None, db.utcnow(), "invA"))
            check_id = cur.lastrowid
        created = monitoring.create_notifications(
            inv, check_id, diff, actor="invA")
        self.assertGreaterEqual(created, 2)  # admin + owner
        b = self.client("invB")
        self.assertNotIn("free-a.example",
                         b.get("/api/notifications").text)
        self.assertEqual(
            b.get("/api/notifications").json()["unread"], 0)


class ClearAll(Base):
    def test_clear_keep_cases_with_guards(self):
        b, admin = self.client("invB"), self.client("admin21")
        self.assertEqual(b.get("/api/admin/clear-all/preview").status_code,
                         403)
        preview = admin.get("/api/admin/clear-all/preview").json()
        self.assertEqual(preview["counts"]["investigations"], 3)
        r = admin.post("/api/admin/clear-all",
                       json={"confirm": "wrong", "skip_backup": True})
        self.assertEqual(r.status_code, 400)
        r = admin.post("/api/admin/clear-all",
                       json={"confirm": "ΚΑΘΑΡΙΣΜΟΣ"})
        self.assertEqual(r.status_code, 400)  # backup passphrase required
        # preserved artefacts: user, setting, api key row, upload file
        with db.connect() as conn:
            conn.execute("INSERT INTO app_settings (key, value) "
                         "VALUES ('keepme','1')")
            conn.execute("INSERT INTO api_keys (provider, ciphertext) "
                         "VALUES ('virustotal','cipher')")
        upload = db.data_dir() / "uploads" / "evidence-a.txt"
        upload.write_text("x", encoding="utf-8")
        r = admin.post("/api/admin/clear-all", json={
            "confirm": "ΚΑΘΑΡΙΣΜΟΣ", "keep_cases": True,
            "backup_passphrase": "clear-backup-pass-123"})
        self.assertEqual(r.status_code, 200, r.text)
        body = r.json()
        self.assertTrue(body["backup"]["encrypted"])
        self.assertEqual(body["remaining"]["investigations"], 0)
        self.assertEqual(body["remaining"]["cases"], 2)
        self.assertFalse(upload.exists())
        self.assertEqual(admin.get("/api/investigations").json(), [])
        cases = admin.get("/api/cases").json()
        self.assertTrue(all(c["investigation_count"] == 0 for c in cases))
        with db.connect() as conn:
            self.assertEqual(conn.execute(
                "SELECT COUNT(*) c FROM users").fetchone()["c"], 4)
            self.assertEqual(conn.execute(
                "SELECT value FROM app_settings WHERE key='keepme'"
            ).fetchone()["value"], "1")
            self.assertEqual(conn.execute(
                "SELECT COUNT(*) c FROM api_keys").fetchone()["c"], 1)
            audit = [dict(x) for x in conn.execute(
                "SELECT * FROM audit_log").fetchall()]
        self.assertEqual(len(audit), 1)
        self.assertEqual(audit[0]["action"], "all_investigations_cleared")
        self.assertNotIn(SECRET, audit[0]["details"])

    def test_clear_delete_cases_and_cli_dry_run(self):
        admin = self.client("admin21")
        env = {**os.environ, "DATA_DIR": self.tmp,
               "MONITORING_SCHEDULER": "false"}
        out = subprocess.run(
            [sys.executable, str(ROOT / "clear_investigations.py"),
             "--dry-run"], capture_output=True, text=True, encoding="utf-8",
            errors="replace", env=env,
            cwd=ROOT, timeout=60)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn('"investigations": 3', out.stdout)
        r = admin.post("/api/admin/clear-all", json={
            "confirm": "ΚΑΘΑΡΙΣΜΟΣ", "keep_cases": False,
            "skip_backup": True})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["remaining"]["cases"], 0)
        self.assertEqual(admin.get("/api/cases").json(), [])


class DocsVersion(Base):
    def test_version_guide_docs(self):
        self.assertEqual(VERSION, "2.31.23")
        for lang in ("el", "en"):
            text = json.dumps(guide.guide_view(lang), ensure_ascii=False)
            self.assertIn("2.31.23", text)
            self.assertIn("ΚΑΘΑΡΙΣΜΟΣ", text)
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("Version 2.31.23", readme)
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertIn("## 2.31.23", changelog)
        wf = (ROOT / ".github/workflows/build-local.yml").read_text(
            encoding="utf-8")
        self.assertIn("tools/release_tools.py preflight", wf)  # BUILD-004 shared naming
        js = (ROOT / "static/app.js").read_text(encoding="utf-8")
        self.assertIn("data-share-send", js)
        self.assertIn("clear_run", js)
        self.assertTrue((ROOT / "clear_investigations.py").exists())
        self.assertTrue(hasattr(privacy, "clear_all"))


if __name__ == "__main__":
    unittest.main()
