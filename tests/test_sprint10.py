"""Sprint 10 v2.10.0: admin user management + retention/trash."""
import json
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="osint-test10-"))
os.environ.setdefault("AUTH_ENABLED", "true")
# Deterministic suite: the in-app scheduler tick (20s after first
# startup) must not race mocked monitoring cycles in other test files.
os.environ["MONITORING_SCHEDULER"] = "false"

from fastapi.testclient import TestClient  # noqa: E402

from app import admin_users, auth, db, guide, main, retention  # noqa: E402


def days_ago(days):
    return (datetime.now(timezone.utc) - timedelta(days=days)).strftime(
        "%Y-%m-%dT%H:%M:%SZ")


class Base(unittest.TestCase):
    def setUp(self):
        self._old = os.environ.get("DATA_DIR")
        self.tmp = tempfile.mkdtemp(prefix="osint-sprint10-")
        os.environ["DATA_DIR"] = self.tmp
        db.init_db()
        main._rate.clear()
        auth.create_user("admin10", "admin-password-123", "admin")
        auth.create_user("inv10", "inv-password-123", "investigator")

    def tearDown(self):
        if self._old is None:
            os.environ.pop("DATA_DIR", None)
        else:
            os.environ["DATA_DIR"] = self._old

    def client(self, username, password):
        c = TestClient(main.app)
        r = c.post("/api/auth/login",
                   json={"username": username, "password": password})
        self.assertEqual(r.status_code, 200, r.text)
        return c

    def admin(self):
        return self.client("admin10", "admin-password-123")

    def make_inv(self, client, target="GR1601101250000000012300695",
                 case_id=None, created_days_ago=0, **flags):
        body = {"target": target}
        if case_id:
            body["case_id"] = case_id
        inv = client.post("/api/investigate", json=body).json()
        with db.connect() as conn:
            conn.execute(
                "UPDATE investigations SET created_at=? WHERE id=?",
                (days_ago(created_days_ago), inv["id"]))
            for key, value in flags.items():
                conn.execute(
                    f"UPDATE investigations SET {key}=? WHERE id=?",
                    (value, inv["id"]))
        return inv


class AdminUsersTests(Base):
    def test_create_temp_force_change_and_reset_revoke(self):
        admin = self.admin()
        created = admin.post("/api/users", json={
            "username": "newinv", "role": "investigator"}).json()
        self.assertIn("temporary_password", created)
        self.assertTrue(created["force_password_change"])
        temp = created["temporary_password"]
        user = self.client("newinv", temp)
        # Forced change blocks normal work but allows change-password.
        self.assertEqual(user.get("/api/cases").status_code, 403)
        self.assertEqual(user.get("/api/me").status_code, 200)
        r = user.post("/api/auth/change-password", json={
            "current_password": temp, "new_password": "my-new-password-1"})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(user.get("/api/cases").status_code, 200)
        # Admin reset: sessions revoked, temp shown once, audit has no pw.
        reset = admin.post(
            f"/api/users/{created['id']}/reset-password").json()
        self.assertNotEqual(reset["temporary_password"], temp)
        self.assertEqual(user.get("/api/cases").status_code, 401)
        with db.connect() as conn:
            audits = " ".join(r["details"] or "" for r in conn.execute(
                "SELECT details FROM audit_log").fetchall())
        self.assertNotIn(reset["temporary_password"], audits)
        self.assertNotIn(temp, audits)

    def test_disable_unlock_role_expiry_and_safeguards(self):
        admin = self.admin()
        users = {u["username"]: u for u in admin.get("/api/users").json()}
        inv = self.client("inv10", "inv-password-123")
        # Self-disable and last-admin demote/delete are refused.
        self.assertEqual(admin.post(
            f"/api/users/{users['admin10']['id']}/disable").status_code, 400)
        self.assertEqual(admin.put(
            f"/api/users/{users['admin10']['id']}/role",
            json={"role": "viewer"}).status_code, 400)
        # Disable revokes credentials immediately.
        admin.post(f"/api/users/{users['inv10']['id']}/disable")
        self.assertEqual(inv.get("/api/cases").status_code, 401)
        c = TestClient(main.app)
        self.assertEqual(c.post("/api/auth/login", json={
            "username": "inv10", "password": "inv-password-123"}
        ).status_code, 401)
        admin.post(f"/api/users/{users['inv10']['id']}/enable")
        inv2 = self.client("inv10", "inv-password-123")
        # Role change immediate: viewer cannot write.
        admin.put(f"/api/users/{users['inv10']['id']}/role",
                  json={"role": "viewer"})
        self.assertEqual(inv2.post("/api/cases", json={
            "title": "x"}).status_code, 403)
        admin.put(f"/api/users/{users['inv10']['id']}/role",
                  json={"role": "investigator"})
        # Revoke sessions without disabling.
        admin.post(f"/api/users/{users['inv10']['id']}/revoke-sessions")
        self.assertEqual(inv2.get("/api/cases").status_code, 401)
        # Lockout state + unlock.
        with db.connect() as conn:
            conn.execute("UPDATE users SET locked_until=?, failed_logins=10 "
                         "WHERE username='inv10'",
                         (days_ago(-1),))
        listed = {u["username"]: u for u in admin.get("/api/users").json()}
        self.assertEqual(listed["inv10"]["status"], "locked")
        admin.post(f"/api/users/{users['inv10']['id']}/unlock")
        self.client("inv10", "inv-password-123")
        # Account expiry in the past blocks login.
        admin.put(f"/api/users/{users['inv10']['id']}/expiry",
                  json={"expires_at": days_ago(1)})
        c = TestClient(main.app)
        self.assertEqual(c.post("/api/auth/login", json={
            "username": "inv10", "password": "inv-password-123"}
        ).status_code, 401)

    def test_delete_user_data_modes_and_csv_no_hash(self):
        admin = self.admin()
        inv = self.client("inv10", "inv-password-123")
        case = inv.post("/api/cases", json={"title": "Keep me"}).json()
        self.make_inv(inv, case_id=case["id"])
        users = {u["username"]: u for u in admin.get("/api/users").json()}
        # Wrong confirmation refused.
        self.assertEqual(admin.request(
            "DELETE", f"/api/users/{users['inv10']['id']}",
            json={"confirm_username": "wrong", "data_mode": "keep"}
        ).status_code, 400)
        # Transfer to admin, then profile gone, data preserved.
        r = admin.request(
            "DELETE", f"/api/users/{users['inv10']['id']}",
            json={"confirm_username": "inv10", "data_mode": "transfer",
                  "transfer_to": "admin10"})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertGreaterEqual(r.json()["transferred"], 2)
        with db.connect() as conn:
            self.assertEqual(conn.execute(
                "SELECT COUNT(*) c FROM investigations "
                "WHERE created_by='admin10'").fetchone()["c"], 1)
            self.assertIsNone(conn.execute(
                "SELECT id FROM users WHERE username='inv10'").fetchone())
        csv_text = admin.get("/api/admin/users.csv").text
        self.assertIn("admin10", csv_text)
        with db.connect() as conn:
            hashes = [r["pass_hash"] for r in conn.execute(
                "SELECT pass_hash FROM users").fetchall()]
        for h in hashes:
            self.assertNotIn(h, csv_text)
        # Investigator cannot use admin endpoints.
        auth.create_user("inv11", "inv-password-123", "investigator")
        plain = self.client("inv11", "inv-password-123")
        self.assertEqual(plain.get("/api/users").status_code, 403)
        self.assertEqual(plain.get("/api/admin/trash").status_code, 403)

    def test_password_policy(self):
        admin = self.admin()
        admin.put("/api/settings/password-policy",
                  json={"min_length": 12, "expiry_days": 0})
        r = admin.post("/api/users", json={
            "username": "shorty", "password": "short123",
            "role": "viewer"})
        self.assertEqual(r.status_code, 400)


class RetentionTests(Base):
    def test_warning_grace_soft_delete_restore_purge(self):
        admin = self.admin()
        inv = self.client("inv10", "inv-password-123")
        old = self.make_inv(inv, created_days_ago=200)  # unassigned >180
        soon = self.make_inv(inv, target="8.8.8.8", created_days_ago=160)
        preview = admin.get("/api/settings/retention/preview").json()
        self.assertEqual(preview["counts"]["warning"], 1)
        # First cycle warns only (grace), nothing deleted yet.
        result = retention.run_retention(actor="admin10")
        self.assertGreaterEqual(result["warned"], 2)
        self.assertEqual(result["soft_deleted"], 0)
        notifs = inv.get("/api/notifications").json()
        self.assertTrue(any(n["kind"] == "retention_warning"
                            for n in notifs["notifications"]))
        dash = inv.get("/api/dashboard").json()
        self.assertGreaterEqual(
            dash["retention"]["counts"]["awaiting_grace"], 1)
        # After grace passes, old moves to trash; soon stays.
        with db.connect() as conn:
            conn.execute("UPDATE investigations SET retention_warned_at=? "
                         "WHERE id=?", (days_ago(8), old["id"]))
        result = retention.run_retention(actor="admin10")
        self.assertEqual(result["soft_deleted"], 1)
        self.assertEqual(
            inv.get(f"/api/investigations/{old['id']}").status_code, 404)
        trash = admin.get("/api/admin/trash").json()
        self.assertEqual([t["id"] for t in trash], [old["id"]])
        # Restore brings it back; re-trash then purge after trash period.
        admin.post(f"/api/admin/trash/{old['id']}/restore")
        self.assertEqual(
            inv.get(f"/api/investigations/{old['id']}").status_code, 200)
        with db.connect() as conn:
            conn.execute("UPDATE investigations SET retention_warned_at=? "
                         "WHERE id=?", (days_ago(8), old["id"]))
        retention.run_retention(actor="admin10")
        with db.connect() as conn:
            conn.execute("UPDATE investigations SET purge_after=? WHERE id=?",
                         (days_ago(1), old["id"]))
        result = retention.run_retention(actor="admin10")
        self.assertEqual(result["purged"], 1)
        with db.connect() as conn:
            self.assertIsNone(conn.execute(
                "SELECT id FROM investigations WHERE id=?",
                (old["id"],)).fetchone())
            audit = conn.execute(
                "SELECT details FROM audit_log WHERE action='retention_purged'"
            ).fetchone()
        self.assertIn("sha256=", audit["details"])
        self.assertNotIn("GR16", audit["details"])

    def test_exemptions_open_pinned_starred_legal_hold(self):
        admin = self.admin()
        inv = self.client("inv10", "inv-password-123")
        case = inv.post("/api/cases", json={"title": "Open"}).json()
        self.make_inv(inv, case_id=case["id"], created_days_ago=900)
        self.make_inv(inv, target="8.8.4.4", created_days_ago=900, pinned=1)
        self.make_inv(inv, target="1.1.1.1", created_days_ago=900,
                      starred_findings_json=json.dumps(
                          [{"label": "x", "value": "y"}]))
        held = self.make_inv(inv, target="9.9.9.9", created_days_ago=900)
        inv.put(f"/api/investigations/{held['id']}/legal-hold",
                json={"value": True})
        preview = admin.get("/api/settings/retention/preview").json()
        self.assertEqual(preview["counts"]["warning"], 0)
        self.assertEqual(preview["counts"]["due"], 0)
        # Closed case: 730-day rule applies.
        closed = inv.post("/api/cases", json={
            "title": "Closed", "status": "κλειστή"}).json()
        self.make_inv(inv, target="8.8.8.8", case_id=closed["id"],
                      created_days_ago=700)
        preview = admin.get("/api/settings/retention/preview").json()
        self.assertEqual(preview["counts"]["warning"], 1)
        # Case legal hold exempts it again.
        inv.put(f"/api/cases/{closed['id']}/legal-hold",
                json={"value": True})
        preview = admin.get("/api/settings/retention/preview").json()
        self.assertEqual(preview["counts"]["warning"], 0)

    def test_settings_and_expiring_filter_and_guide(self):
        admin = self.admin()
        inv = self.client("inv10", "inv-password-123")
        self.make_inv(inv, created_days_ago=160)
        expiring = inv.get("/api/investigations?expiring=true").json()
        self.assertEqual(len(expiring), 1)
        self.assertIsNotNone(expiring[0]["retention"])
        r = admin.put("/api/settings/retention", json={
            "enabled": True, "unassigned_days": 90, "closed_case_days": 365,
            "warn_days": [30, 7], "trash_days": 30, "grace_days": 7})
        self.assertEqual(r.json()["settings"]["unassigned_days"], 90)
        self.assertEqual(inv.put("/api/settings/retention", json={
            "enabled": True, "unassigned_days": 90, "closed_case_days": 365,
            "warn_days": [30, 7], "trash_days": 30, "grace_days": 7}
        ).status_code, 403)
        ids = [s["id"] for s in guide.SECTIONS]
        self.assertIn("user-admin", ids)
        self.assertIn("retention", ids)
        for section in guide.SECTIONS:
            self.assertEqual([b[0] for b in section["el"]["blocks"]],
                             [b[0] for b in section["en"]["blocks"]],
                             section["id"])


if __name__ == "__main__":
    unittest.main()
