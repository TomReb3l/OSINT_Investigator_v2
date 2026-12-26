"""v2.31.15 demo accounts cannot change password."""
import os
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="osint-test313-"))
os.environ["MONITORING_SCHEDULER"] = "false"

from fastapi.testclient import TestClient  # noqa: E402

from app import auth, db, guide, main  # noqa: E402
from app.paths import VERSION  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
JS = (ROOT / "static" / "app.js").read_text(encoding="utf-8")


class DemoPasswordLocked(unittest.TestCase):
    def setUp(self):
        self._old = os.environ.get("DATA_DIR")
        os.environ["DATA_DIR"] = tempfile.mkdtemp(prefix="osint-s313-")
        db.init_db()
        main._rate.clear()
        auth.create_user("admin313", "admin-password-123", "admin")
        auth.create_user("inv313", "inv-password-123", "investigator")
        auth.create_user("demo313", "demo-password-123", "investigator",
                         is_demo=True)
        self.admin = self.client("admin313", "admin-password-123")

    def tearDown(self):
        if self._old is None:
            os.environ.pop("DATA_DIR", None)
        else:
            os.environ["DATA_DIR"] = self._old

    def client(self, username, password):
        c = TestClient(main.app)
        r = c.post("/api/auth/login", json={
            "username": username, "password": password})
        self.assertEqual(r.status_code, 200, r.text)
        return c

    def test_demo_direct_api_rejected_el_en_password_unchanged(self):
        demo = self.client("demo313", "demo-password-123")
        r = demo.post("/api/auth/change-password?lang=el", json={
            "current_password": "demo-password-123",
            "new_password": "attacker-password-123"})
        self.assertEqual(r.status_code, 403, r.text)
        self.assertIn("διαχειριστή", r.json()["detail"])
        r_en = demo.post("/api/auth/change-password?lang=en", json={
            "current_password": "demo-password-123",
            "new_password": "attacker-password-123"})
        self.assertEqual(r_en.status_code, 403, r_en.text)
        self.assertIn("administrator", r_en.json()["detail"])
        # Old password still works, attempted new one does not.
        self.client("demo313", "demo-password-123")
        bad = TestClient(main.app).post("/api/auth/login", json={
            "username": "demo313", "password": "attacker-password-123"})
        self.assertEqual(bad.status_code, 401)

    def test_normal_investigator_changes_password(self):
        inv = self.client("inv313", "inv-password-123")
        r = inv.post("/api/auth/change-password", json={
            "current_password": "inv-password-123",
            "new_password": "inv-new-password-123"})
        self.assertEqual(r.status_code, 200, r.text)
        self.client("inv313", "inv-new-password-123")

    def test_admin_create_and_reset_demo_no_forced_change(self):
        r = self.admin.post("/api/users", json={
            "username": "demo-created", "password": "",
            "role": "investigator", "is_demo": True})
        self.assertEqual(r.status_code, 200, r.text)
        created = r.json()
        self.assertFalse(created["force_password_change"])
        demo = self.client("demo-created", created["temporary_password"])
        self.assertFalse(
            demo.get("/api/me").json()["user"]["force_password_change"])
        self.assertEqual(demo.get("/api/dashboard").status_code, 200)

        with db.connect() as conn:
            demo_id = conn.execute(
                "SELECT id FROM users WHERE username='demo313'"
            ).fetchone()["id"]
        reset = self.admin.post(f"/api/users/{demo_id}/reset-password")
        self.assertEqual(reset.status_code, 200, reset.text)
        self.assertFalse(reset.json()["force_password_change"])
        demo2 = self.client("demo313", reset.json()["temporary_password"])
        self.assertFalse(
            demo2.get("/api/me").json()["user"]["force_password_change"])
        self.assertEqual(demo2.get("/api/dashboard").status_code, 200)

    def test_legacy_forced_flag_cleared_and_marking_clears(self):
        with db.connect() as conn:
            conn.execute(
                "UPDATE users SET force_password_change=1 "
                "WHERE username='demo313'")
        demo = self.client("demo313", "demo-password-123")
        self.assertFalse(
            demo.get("/api/me").json()["user"]["force_password_change"])
        self.assertEqual(demo.get("/api/dashboard").status_code, 200)
        with db.connect() as conn:
            flag = conn.execute(
                "SELECT force_password_change FROM users "
                "WHERE username='demo313'").fetchone()[0]
        self.assertEqual(flag, 0)

        auth.create_user("soon-demo", "soon-password-123", "investigator",
                         force_password_change=True)
        with db.connect() as conn:
            uid = conn.execute(
                "SELECT id FROM users WHERE username='soon-demo'"
            ).fetchone()["id"]
        r = self.admin.put(f"/api/users/{uid}/demo",
                            json={"is_demo": True})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertFalse(r.json()["force_password_change"])

    def test_password_expiry_does_not_trap_demo(self):
        r = self.admin.put("/api/settings/password-policy", json={
            "min_length": 8, "expiry_days": 1})
        self.assertEqual(r.status_code, 200, r.text)
        with db.connect() as conn:
            conn.execute(
                "UPDATE users SET password_changed_at='2020-01-01T00:00:00Z' "
                "WHERE username IN ('demo313','inv313')")
        demo = self.client("demo313", "demo-password-123")
        self.assertFalse(
            demo.get("/api/me").json()["user"]["force_password_change"])
        self.assertEqual(demo.get("/api/dashboard").status_code, 200)
        inv = self.client("inv313", "inv-password-123")
        self.assertTrue(
            inv.get("/api/me").json()["user"]["force_password_change"])

    def test_ui_hidden_guide_and_version(self):
        self.assertEqual(VERSION, "2.31.19")
        self.assertIn('u.is_demo ? "" : `<button id="changepwbtn"', JS)
        self.assertIn('securityPw.classList.toggle("hidden", !!u.is_demo)', JS)
        self.assertIn('demo_password_locked', JS)
        self.assertIn('if (u.force_password_change && !u.is_demo)', JS)
        for lang in ("el", "en"):
            text = str(guide.guide_view(lang))
            self.assertIn("v2.31.19", text)
        self.assertIn("δεν μπορεί να αλλάξει κωδικό",
                      str(guide.guide_view("el")))
        self.assertIn("cannot change its password",
                      str(guide.guide_view("en")))


if __name__ == "__main__":
    unittest.main()
