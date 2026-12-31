"""v2.20.1: delete investigation (trash+undo, protections) + simple UI."""
import os
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="osint-test19-"))
os.environ.setdefault("AUTH_ENABLED", "true")
os.environ["MONITORING_SCHEDULER"] = "false"

from fastapi.testclient import TestClient  # noqa: E402

from app import auth, db, main, retention  # noqa: E402
from app.paths import VERSION  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


def insert_inv(target="example.com", **kw):
    cols = {"case_id": None, "pinned": 0, "legal_hold": 0,
            "starred_findings_json": "[]"}
    cols.update(kw)
    with db.connect() as conn:
        cur = conn.execute(
            "INSERT INTO investigations (case_id, target, type, confidence, "
            "result_json, sources_json, sha256, created_by, created_at, "
            "pinned, legal_hold, starred_findings_json) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (cols["case_id"], target, "domain", "ανεπιβεβαίωτο",
             '{"summary":"demo","sections":[]}', "[]", "a" * 64,
             "admin19", db.utcnow(), cols["pinned"], cols["legal_hold"],
             cols["starred_findings_json"]))
        return cur.lastrowid


class DeleteTests(unittest.TestCase):
    def setUp(self):
        self._old = os.environ.get("DATA_DIR")
        self.tmp = tempfile.mkdtemp(prefix="osint-sprint19-")
        os.environ["DATA_DIR"] = self.tmp
        db.init_db()
        auth.create_user("admin19", "admin-password-123", "admin")
        auth.create_user("viewer19", "viewer-password-123", "viewer")
        self.client = TestClient(main.app)
        r = self.client.post("/api/auth/login", json={
            "username": "admin19", "password": "admin-password-123"})
        assert r.status_code == 200, r.text

    def tearDown(self):
        if self._old is None:
            os.environ.pop("DATA_DIR", None)
        else:
            os.environ["DATA_DIR"] = self._old

    def test_soft_delete_trash_restore_audit_no_content(self):
        inv_id = insert_inv("secret-target.example")
        r = self.client.delete(f"/api/investigations/{inv_id}")
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["deleted"], inv_id)
        self.assertEqual(r.json()["trash_days"], 30)
        # gone from lists, present in trash
        ids = [i["id"] for i in self.client.get("/api/investigations").json()]
        self.assertNotIn(inv_id, ids)
        self.assertIn(inv_id, [t["id"] for t in retention.trash_list()])
        # audit without target/content
        with db.connect() as conn:
            rows = [dict(x) for x in conn.execute(
                "SELECT * FROM audit_log WHERE action='investigation_deleted'"
            ).fetchall()]
        self.assertEqual(len(rows), 1)
        self.assertNotIn("secret-target", str(rows))
        # undo / restore
        r = self.client.post(f"/api/investigations/{inv_id}/restore")
        self.assertEqual(r.status_code, 200, r.text)
        ids = [i["id"] for i in self.client.get("/api/investigations").json()]
        self.assertIn(inv_id, ids)

    def test_protections_refused_with_explanation(self):
        for kw, word in (({"pinned": 1}, "καρφιτσωμένη"),
                         ({"legal_hold": 1}, "νομική διατήρηση"),
                         ({"starred_findings_json": '[{"label":"x"}]'}, "αστέρι")):
            inv_id = insert_inv(**kw)
            # Greek mode keeps the Greek explanation (English mode: FIX-01).
            r = self.client.delete(f"/api/investigations/{inv_id}",
                                   headers={"X-Lang": "el"})
            self.assertEqual(r.status_code, 409, r.text)
            self.assertIn(word, r.json()["detail"])

    def test_viewer_cannot_delete(self):
        inv_id = insert_inv()
        c = TestClient(main.app)
        r = c.post("/api/auth/login", json={
            "username": "viewer19", "password": "viewer-password-123"})
        self.assertEqual(r.status_code, 200, r.text)
        r = c.delete(f"/api/investigations/{inv_id}")
        self.assertEqual(r.status_code, 403, r.text)
        r = c.post(f"/api/investigations/{inv_id}/restore")
        self.assertEqual(r.status_code, 403, r.text)

    def test_delete_missing_404(self):
        r = self.client.delete("/api/investigations/99999")
        self.assertEqual(r.status_code, 404)


class SimpleUiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.html = (ROOT / "static/index.html").read_text(encoding="utf-8")
        cls.js = (ROOT / "static/app.js").read_text(encoding="utf-8")
        cls.css = (ROOT / "static/styles.css").read_text(encoding="utf-8")

    def test_version_2190(self):
        self.assertEqual(VERSION, "1.9.11")
        self.assertIn("Version 1.9.11",
                      (ROOT / "README.md").read_text(encoding="utf-8"))
        self.assertIn("## 1.9.11",
                      (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"))
        wf = (ROOT / ".github/workflows/build-local.yml").read_text(
            encoding="utf-8")
        self.assertIn("tools/release_tools.py preflight", wf)  # BUILD-004 shared naming

    def test_home_one_screen_structure(self):
        # run button right after target, options/examples collapsed
        self.assertLess(self.html.index('id="target"'),
                        self.html.index('id="run"'))
        self.assertLess(self.html.index('id="run"'),
                        self.html.index('id="hero-options"'))
        self.assertIn('class="hero-options"', self.html)
        self.assertIn('class="row examples"', self.html)
        self.assertIn('id="headermenu"', self.html)
        self.assertIn('id="headermore"', self.html)

    def test_tabs_frequent_first_advanced_more(self):
        order = [self.html.index(f'data-tab="{t}"') for t in
                 ("summary", "investigations", "pivots", "notes", "dossier")]
        self.assertEqual(order, sorted(order))
        self.assertIn('id="tabs-more"', self.html)
        self.assertIn('class="tab-advanced"', self.html)

    def test_delete_button_everywhere_and_toast_undo(self):
        self.assertIn("data-delete-inv", self.js)
        self.assertIn("deleteInvBtn(inv)", self.js)
        self.assertIn("bindDeleteButtons", self.js)
        self.assertIn("askConfirm", self.js)
        self.assertIn("showToast", self.js)
        self.assertIn("/restore", self.js)
        self.assertIn('id="toastbox"', self.html)
        self.assertIn('id="confirmpanel"', self.html)

    def test_result_order_what_found_next_details(self):
        self.assertIn("what-found", self.js)
        self.assertIn("what-next", self.js)
        self.assertIn("finding-section", self.js)
        self.assertIn("result-actions", self.js)
        self.assertLess(self.js.index("whatFound"), self.js.index("what-next"))

    def test_progress_cancel_autosave(self):
        self.assertIn("showRunProgress", self.js)
        self.assertIn("AbortController", self.js)
        self.assertIn("saveDraft", self.js)
        self.assertIn("restoreDrafts", self.js)
        self.assertIn("clearDrafts", self.js)

    def test_i18n_parity_new_keys(self):
        for key in ("delete_inv", "what_found", "what_next", "more_btn",
                    "hero_options", "undo_btn"):
            self.assertGreaterEqual(self.js.count(key + ":"), 2, key)


if __name__ == "__main__":
    unittest.main()
