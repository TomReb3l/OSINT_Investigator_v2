"""v2.31.15 ephemeral demo accounts + chips/export/redacted/pivot noise."""
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="osint-test312-"))
os.environ["MONITORING_SCHEDULER"] = "false"

from fastapi.testclient import TestClient  # noqa: E402

from app import auth, db, entities, guide, keyed_sources, lookups, main  # noqa: E402
from app.paths import VERSION  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
JS = (ROOT / "static" / "app.js").read_text(encoding="utf-8")
HTML = (ROOT / "static" / "index.html").read_text(encoding="utf-8")
IBAN = "GR1601101250000000012300695"


def fake_result(target="demo@example.com", type_="email"):
    return {"target": target, "type": type_, "summary": "DEMO summary",
            "confidence": "πιθανό", "sources": ["DEMO"], "caveats": [],
            "entities": [{"type": type_, "value": target},
                         {"type": "domain", "value": "example.com",
                          "reason": "DEMO reason", "source": "DEMO"}],
            "sections": [{"title": "DEMO", "items": [
                {"label": "Email", "value": target}]}],
            "next_steps": []}


class DemoEphemeral(unittest.TestCase):
    def setUp(self):
        self._old = os.environ.get("DATA_DIR")
        os.environ["DATA_DIR"] = tempfile.mkdtemp(prefix="osint-s312-")
        db.init_db()
        main._rate.clear()
        auth.create_user("admin312", "admin-password-123", "admin")
        auth.create_user("inv312", "inv-password-123", "investigator")
        self.admin = TestClient(main.app)
        r = self.admin.post("/api/auth/login", json={
            "username": "admin312", "password": "admin-password-123"})
        self.assertEqual(r.status_code, 200, r.text)
        r = self.admin.post("/api/users", json={
            "username": "demo-api", "password": "demo-password-123",
            "role": "investigator", "is_demo": True})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertTrue(r.json()["is_demo"])
        for name in ("demo-a", "demo-b"):
            auth.create_user(name, "demo-password-123", "investigator",
                             is_demo=True)

    def tearDown(self):
        if self._old is None:
            os.environ.pop("DATA_DIR", None)
        else:
            os.environ["DATA_DIR"] = self._old

    def client(self, username, password="demo-password-123"):
        c = TestClient(main.app)
        r = c.post("/api/auth/login", json={
            "username": username, "password": password})
        self.assertEqual(r.status_code, 200, r.text)
        return c

    def counts(self):
        with db.connect() as conn:
            return {t: conn.execute(
                f"SELECT COUNT(*) FROM {t}").fetchone()[0]
                for t in ("investigations", "cases", "notes",
                          "web_evidence", "pivots", "notifications")}

    def test_two_demo_no_storage_no_leakage(self):
        before = self.counts()
        a = self.client("demo-a")
        me = a.get("/api/me").json()
        self.assertTrue(me["user"]["is_demo"])
        self.assertEqual(me["unread_notifications"], 0)
        with patch.object(lookups, "investigate",
                          side_effect=lambda t, ty=None, **kw:
                          fake_result(t, ty or "email")):
            r = a.post("/api/investigate", json={
                "target": "demo@example.com", "type": "email"})
            self.assertEqual(r.status_code, 200, r.text)
            inv = r.json()
            self.assertIsNone(inv["id"])
            self.assertTrue(inv["ephemeral"] and inv["demo_ephemeral"])
            self.assertEqual(inv["seen_before"], [])
            r2 = a.post("/api/quick", json={
                "target": "other@example.com", "type": "email"})
            self.assertIsNone(r2.json()["id"])
            bulk = a.post("/api/bulk", json={
                "text": "demo@example.com"})
            self.assertEqual(bulk.status_code, 200, bulk.text)
            self.assertIsNone(bulk.json()["results"][0]["investigation_id"])
        self.assertEqual(self.counts(), before)
        # second tester + same tester history all empty
        for c in (a, self.client("demo-b")):
            self.assertEqual(c.get("/api/investigations").json(), [])
            self.assertEqual(c.get("/api/cases").json(), [])
            self.assertEqual(c.get("/api/notifications").json(), {"notifications": [], "unread": 0, "demo_ephemeral": True})
            self.assertEqual(c.get("/api/audit").json(), [])
            self.assertEqual(c.get("/api/search?q=demo").json()["total"], 0)
            dash = c.get("/api/dashboard").json()
            self.assertTrue(dash["demo_ephemeral"])
            self.assertEqual(dash["recent_investigations"], [])
            self.assertEqual(dash["recent_cases"], [])
            dup = c.get("/api/duplicate",
                        params={"target": "demo@example.com",
                                "type": "email"})
            self.assertFalse(dup.json()["duplicate"])
        # audit has no demo target/result
        with db.connect() as conn:
            rows = conn.execute(
                "SELECT actor, action, details FROM audit_log "
                "WHERE actor IN ('demo-a','demo-b')").fetchall()
        self.assertTrue(rows)
        for row in rows:
            self.assertNotIn("example.com", row["details"] or "")
            self.assertNotIn("DEMO summary", row["details"] or "")
        # demo writes refused
        self.assertEqual(a.post("/api/cases", json={
            "title": "DEMO case"}).status_code, 403)
        self.assertEqual(a.post("/api/notes", json={
            "title": "x", "body": "y"}).status_code, 403)
        self.assertEqual(self.counts(), before)

    def test_demo_file_and_ephemeral_export_redacted(self):
        a = self.client("demo-a")
        before = self.counts()
        r = a.post("/api/file", files={
            "file": ("osint-demo.txt", b"demo@example.com", "text/plain")})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertIsNone(r.json()["id"])
        self.assertEqual(self.counts(), before)
        inv = {"target": IBAN, "type": "iban", "ephemeral": True,
               "demo_ephemeral": True, "confidence": "πιθανό",
               "result": fake_result(IBAN, "iban")}
        normal = a.post("/api/investigations/ephemeral/export", json={
            "investigation": inv, "format": "txt", "lang": "el"})
        redacted = a.post("/api/investigations/ephemeral/export", json={
            "investigation": inv, "format": "txt", "lang": "el",
            "redacted": True})
        self.assertEqual(normal.status_code, 200, normal.text)
        self.assertEqual(redacted.status_code, 200, redacted.text)
        self.assertIn(IBAN, normal.text)
        self.assertNotIn(IBAN, redacted.text)
        self.assertIn("ΑΝΩΝΥΜΟΠΟΙΗΜΕΝΗ", redacted.text)
        self.assertIn("πεδία", redacted.text)
        self.assertNotIn("καλύφθηκαν 0", redacted.text)
        self.assertNotEqual(normal.content, redacted.content)
        self.assertIn("-redacted", redacted.headers["content-disposition"])
        js = a.post("/api/investigations/ephemeral/export", json={
            "investigation": inv, "format": "json", "redacted": True})
        self.assertTrue(js.json()["redaction"]["redacted"])
        self.assertGreater(js.json()["redaction"]["masked_fields"], 0)
        self.assertNotIn(IBAN, js.text)

    def test_normal_investigator_unchanged_and_share_to_demo_rejected(self):
        inv_c = self.client("inv312", "inv-password-123")
        with patch.object(lookups, "investigate",
                          side_effect=lambda t, ty=None, **kw:
                          fake_result(t, ty or "email")):
            r = inv_c.post("/api/investigate", json={
                "target": "demo@example.com", "type": "email",
                "force": True})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertIsNotNone(r.json()["id"])
        self.assertEqual(len(inv_c.get("/api/investigations").json()), 1)
        share = inv_c.post(
            f"/api/investigations/{r.json()['id']}/share",
            json={"username": "demo-a", "level": "viewer"})
        self.assertIn(share.status_code, (400, 404, 422))

    def test_admin_mark_and_cleanup_preview_confirm(self):
        # old history for a normal user, then mark demo + cleanup
        auth.create_user("test-account", "demo-password-123",
                         "investigator")
        with db.connect() as conn:
            uid = conn.execute(
                "SELECT id FROM users WHERE username='test-account'"
            ).fetchone()[0]
        c = self.client("test-account")
        with patch.object(lookups, "investigate",
                          side_effect=lambda t, ty=None, **kw:
                          fake_result(t, ty or "email")):
            old = c.post("/api/investigate", json={
                "target": "demo@example.com", "type": "email",
                "force": True})
        self.assertIsNotNone(old.json()["id"])
        # normal user data that must survive
        inv_c = self.client("inv312", "inv-password-123")
        with patch.object(lookups, "investigate",
                          side_effect=lambda t, ty=None, **kw:
                          fake_result(t, ty or "email")):
            keep = inv_c.post("/api/investigate", json={
                "target": "keep@example.com", "type": "email",
                "force": True})
        mark = self.admin.put(f"/api/users/{uid}/demo",
                              json={"is_demo": True})
        self.assertEqual(mark.status_code, 200, mark.text)
        self.assertEqual(
            mark.json()["cleanup_preview"]["counts"]["investigations"], 1)
        preview = self.admin.get(f"/api/users/{uid}/demo-cleanup/preview")
        self.assertEqual(preview.json()["counts"]["investigations"], 1)
        bad = self.admin.post(f"/api/users/{uid}/demo-cleanup", json={
            "confirm_username": "test-account",
            "confirm_phrase": "wrong"})
        self.assertEqual(bad.status_code, 400)
        self.assertEqual(self.counts()["investigations"], 2)
        ok = self.admin.post(f"/api/users/{uid}/demo-cleanup", json={
            "confirm_username": "test-account",
            "confirm_phrase": "ΚΑΘΑΡΙΣΜΟΣ DEMO"})
        self.assertEqual(ok.status_code, 200, ok.text)
        self.assertEqual(ok.json()["deleted_counts"]["investigations"], 1)
        self.assertEqual(self.counts()["investigations"], 1)
        self.assertEqual(
            len(inv_c.get("/api/investigations").json()), 1)
        self.assertIsNotNone(keep.json()["id"])
        # admin cannot be demo; role alias demo
        with db.connect() as conn:
            admin_id = conn.execute(
                "SELECT id FROM users WHERE username='admin312'"
            ).fetchone()[0]
        self.assertEqual(self.admin.put(
            f"/api/users/{admin_id}/demo",
            json={"is_demo": True}).status_code, 400)
        alias = self.admin.post("/api/users", json={
            "username": "demo-alias", "password": "demo-password-123",
            "role": "demo"})
        self.assertEqual(alias.status_code, 200, alias.text)
        self.assertTrue(alias.json()["is_demo"])
        self.assertEqual(alias.json()["role"], "investigator")

    def test_bulk_existing_three_demo_cleanup(self):
        ids = []
        for name in ("test-1", "test-2", "test-3"):
            auth.create_user(name, "demo-password-123", "investigator")
            c = self.client(name)
            with patch.object(lookups, "investigate",
                              side_effect=lambda t, ty=None, **kw:
                              fake_result(t, ty or "email")):
                r = c.post("/api/investigate", json={
                    "target": "demo@example.com", "type": "email",
                    "force": True})
            self.assertIsNotNone(r.json()["id"])
        with db.connect() as conn:
            ids = [conn.execute(
                "SELECT id FROM users WHERE username=?", (n,)
            ).fetchone()[0] for n in ("test-1", "test-2", "test-3")]
            admin_id = conn.execute(
                "SELECT id FROM users WHERE username='admin312'"
            ).fetchone()[0]
        # normal investigator history must survive
        inv_c = self.client("inv312", "inv-password-123")
        with patch.object(lookups, "investigate",
                          side_effect=lambda t, ty=None, **kw:
                          fake_result(t, ty or "email")):
            inv_c.post("/api/investigate", json={
                "target": "keep@example.com", "type": "email",
                "force": True})
        self.assertEqual(self.counts()["investigations"], 4)
        # atomic: including admin rejects whole bulk mark
        bad = self.admin.put("/api/admin/users/demo-bulk", json={
            "user_ids": ids + [admin_id], "is_demo": True})
        self.assertEqual(bad.status_code, 400)
        users = {u["username"]: u
                 for u in self.admin.get("/api/users").json()}
        self.assertFalse(users["test-1"]["is_demo"])
        # preview before marking rejected (not demo yet)
        self.assertEqual(self.admin.post(
            "/api/admin/users/demo-cleanup/preview",
            json={"user_ids": ids}).status_code, 400)
        mark = self.admin.put("/api/admin/users/demo-bulk", json={
            "user_ids": ids, "is_demo": True})
        self.assertEqual(mark.status_code, 200, mark.text)
        self.assertEqual(mark.json()["usernames"],
                         ["test-1", "test-2", "test-3"])
        self.assertEqual(
            mark.json()["cleanup_preview_totals"]["investigations"], 3)
        preview = self.admin.post(
            "/api/admin/users/demo-cleanup/preview",
            json={"user_ids": ids})
        self.assertEqual(preview.status_code, 200, preview.text)
        self.assertTrue(preview.json()["dry_run"])
        self.assertEqual(preview.json()["counts"]["investigations"], 3)
        self.assertEqual(self.counts()["investigations"], 4)
        # wrong count/phrase: nothing deleted
        for body in ({"user_ids": ids,
                      "confirm_phrase": "ΚΑΘΑΡΙΣΜΟΣ DEMO",
                      "confirm_count": 2},
                     {"user_ids": ids, "confirm_phrase": "wrong",
                      "confirm_count": 3}):
            self.assertEqual(self.admin.post(
                "/api/admin/users/demo-cleanup", json=body).status_code,
                400)
        self.assertEqual(self.counts()["investigations"], 4)
        ok = self.admin.post("/api/admin/users/demo-cleanup", json={
            "user_ids": ids, "confirm_phrase": "ΚΑΘΑΡΙΣΜΟΣ DEMO",
            "confirm_count": 3})
        self.assertEqual(ok.status_code, 200, ok.text)
        self.assertEqual(ok.json()["deleted_counts"]["investigations"], 3)
        self.assertEqual(self.counts()["investigations"], 1)
        self.assertEqual(len(inv_c.get("/api/investigations").json()), 1)
        # now ephemeral: new demo search stores nothing
        c = self.client("test-1")
        with patch.object(lookups, "investigate",
                          side_effect=lambda t, ty=None, **kw:
                          fake_result(t, ty or "email")):
            r = c.post("/api/investigate", json={
                "target": "demo@example.com", "type": "email"})
        self.assertIsNone(r.json()["id"])
        self.assertEqual(self.counts()["investigations"], 1)
        self.assertIn("bulk_demo_mark", JS)
        self.assertIn("bulk_demo_list", HTML)


class ChipsPanelRedactedNoise(unittest.TestCase):
    def test_lock_chips_and_export_panel_stays_open(self):
        self.assertIn("lockedShownType", JS)
        self.assertIn('domain: ["domain", "ip"]', JS)
        self.assertIn('wallet: ["wallet", "iban"]', JS)
        self.assertIn("badge.dataset.shownType = shown", JS)
        self.assertIn('details class="export-panel" open', JS)
        self.assertIn("data-ephemeral-export", JS)
        self.assertIn("Export panel stays open", JS)
        self.assertIn("demo_ephemeral_banner", JS)
        self.assertIn("new_is_demo", HTML)
        self.assertIn("demo-cleanup-preview", HTML)

    def test_otx_and_bio_pivot_noise(self):
        items = keyed_sources.parse_otx_general(
            {"pulse_info": {"count": 2, "pulses": [
                {"name": "Unrelated campaign XYZ", "tags": ["apt"]},
                {"name": "Noise pulse", "adversary": "Someone"}]}},
            target="example.com")
        text = json.dumps(items, ensure_ascii=False)
        self.assertNotIn("Unrelated campaign XYZ", text)
        self.assertNotIn("Noise pulse", text)
        self.assertIn("χωρίς ορατή σύνδεση", text)
        rel = keyed_sources.parse_otx_general(
            {"pulse_info": {"count": 1, "pulses": [
                {"name": "example.com phishing", "tags": []}]}},
            target="example.com")
        self.assertIn("example.com phishing",
                      json.dumps(rel, ensure_ascii=False))
        noisy = {"summary": "", "entities": [
            {"type": "domain", "value": "deadspace.wtf",
             "pivot": False, "reason": "bio"}],
            "sections": [{"title": "GitHub δημόσιο προφίλ", "items": [
                {"label": "blog", "value": "deadspace.wtf"}]}]}
        self.assertNotIn("deadspace.wtf", entities.investigation_text(noisy))
        steps = lookups._next_steps({"entities": [
            {"type": "username", "value": "demo"},
            {"type": "domain", "value": "deadspace.wtf",
             "pivot": False},
            {"type": "domain", "value": "example.com",
             "reason": "δηλωμένος ιστότοπος στο επιβεβαιωμένο GitHub προφίλ"}]})
        joined = json.dumps(steps, ensure_ascii=False)
        self.assertNotIn("deadspace.wtf", joined)
        self.assertIn("δηλωμένος ιστότοπος", joined)

    def test_version_guide(self):
        self.assertEqual(VERSION, "2.31.23")
        for lang in ("el", "en"):
            text = str(guide.guide_view(lang))
            self.assertIn("v2.31.23", text)
            self.assertIn("ΚΑΘΑΡΙΣΜΟΣ DEMO", text)
        self.assertIn("Version 2.31.23",
                      (ROOT / "README.md").read_text(encoding="utf-8"))
        self.assertIn("## 2.31.23",
                      (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
