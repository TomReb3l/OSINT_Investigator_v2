"""Sprint 14 v2.14.0: TOTP 2FA, backup/restore, hardening."""
import io
import os
import tempfile
import time
import unittest
from pathlib import Path

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="osint-test14-"))
os.environ.setdefault("AUTH_ENABLED", "true")
os.environ["MONITORING_SCHEDULER"] = "false"

from fastapi.testclient import TestClient  # noqa: E402

from app import auth, backup as backup_mod, db, guide, main, security  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
ADMIN_PW = "admin-password-123"
INV_PW = "inv-password-123"


class Base(unittest.TestCase):
    def setUp(self):
        self._old = os.environ.get("DATA_DIR")
        self.tmp = tempfile.mkdtemp(prefix="osint-sprint14-")
        os.environ["DATA_DIR"] = self.tmp
        db.init_db()
        main._rate.clear()
        auth.create_user("admin14", ADMIN_PW, "admin")
        auth.create_user("inv14", INV_PW, "investigator")
        auth.create_user("view14", "view-password-123", "viewer")

    def tearDown(self):
        if self._old is None:
            os.environ.pop("DATA_DIR", None)
        else:
            os.environ["DATA_DIR"] = self._old

    def login(self, username="admin14", password=ADMIN_PW):
        c = TestClient(main.app)
        r = c.post("/api/auth/login",
                   json={"username": username, "password": password})
        self.assertEqual(r.status_code, 200, r.text)
        return c, r.json()

    def enroll(self, c, password=ADMIN_PW):
        r = c.post("/api/auth/totp/enroll", json={"password": password})
        self.assertEqual(r.status_code, 200, r.text)
        secret = r.json()["secret"].replace(" ", "")
        self.assertTrue(r.json()["otpauth_uri"].startswith("otpauth://totp/"))
        code = security.totp_code(secret)
        r = c.post("/api/auth/totp/confirm", json={"code": code})
        self.assertEqual(r.status_code, 200, r.text)
        return secret, r.json()["backup_codes"]


class TotpUnit(unittest.TestCase):
    def test_rfc6238_vector(self):
        # RFC 6238 SHA1 test secret "12345678901234567890" base32.
        import base64
        secret = base64.b32encode(b"12345678901234567890").decode()
        self.assertEqual(security.totp_code(secret, at=59), "287082")
        self.assertEqual(security.totp_code(secret, at=1111111109),
                         "081804")

    def test_replay_rejected(self):
        secret = security.generate_secret()
        now = time.time()
        code = security.totp_code(secret, at=now)
        step = security.verify_totp(secret, code, at=now)
        self.assertIsNotNone(step)
        self.assertIsNone(
            security.verify_totp(secret, code, last_step=step, at=now))

    def test_qr_svg_local(self):
        svg = security.qr_svg(security.otpauth_uri("user1", "JBSWY3DPEHPK3PXP"))
        self.assertIn("<svg", svg)


class TotpFlow(Base):
    def test_enroll_login_challenge_and_backup_code(self):
        c, _ = self.login()
        # Default policy: admin required, grace active -> full session.
        st = c.get("/api/auth/totp").json()
        self.assertTrue(st["required"])
        self.assertTrue(st["in_grace"])
        secret, codes = self.enroll(c)
        self.assertEqual(len(codes), 10)
        st = c.get("/api/auth/totp").json()
        self.assertTrue(st["enabled"])
        self.assertEqual(st["backup_codes_remaining"], 10)
        c.post("/api/auth/logout")
        # Password alone no longer creates a session.
        c2, body = self.login()
        self.assertTrue(body["requires_2fa"])
        self.assertEqual(c2.get("/api/me").json()["user"], None)
        # Wrong code rejected, backup code works once.
        r = c2.post("/api/auth/login/2fa",
                    json={"challenge": body["challenge"], "code": "000000"})
        self.assertEqual(r.status_code, 401)
        r = c2.post("/api/auth/login/2fa",
                    json={"challenge": body["challenge"], "code": codes[0]})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertIsNotNone(c2.get("/api/me").json()["user"])
        # Same backup code cannot be reused.
        c2.post("/api/auth/logout")
        _, body = self.login()
        r = TestClient(main.app).post(
            "/api/auth/login/2fa",
            json={"challenge": body["challenge"], "code": codes[0]})
        self.assertEqual(r.status_code, 401)

    def test_lockout_after_failures(self):
        c, _ = self.login()
        self.enroll(c)
        c.post("/api/auth/logout")
        for _ in range(security.MAX_TOTP_FAILURES):
            _, body = self.login()
            r = TestClient(main.app).post(
                "/api/auth/login/2fa",
                json={"challenge": body["challenge"], "code": "000000"})
            self.assertEqual(r.status_code, 401)
        with db.connect() as conn:
            row = conn.execute(
                "SELECT totp_locked_until FROM users "
                "WHERE username='admin14'").fetchone()
        self.assertGreater(row["totp_locked_until"], db.utcnow())

    def test_policy_all_required_grace_expired_enroll_only(self):
        c, _ = self.login()
        r = c.put("/api/settings/security", json={
            "totp_mode": "all_required", "grace_days": 0,
            "session_idle_minutes": 480, "session_absolute_hours": 168})
        self.assertEqual(r.status_code, 200, r.text)
        # Expire grace manually.
        with db.connect() as conn:
            conn.execute("UPDATE users SET totp_grace_until='2000-01-01T00:00:00Z'")
        inv, body = self.login("inv14", INV_PW)
        self.assertEqual(body["scope"], "enroll_only")
        self.assertEqual(inv.get("/api/cases").status_code, 403)
        self.assertEqual(inv.get("/api/auth/totp").status_code, 200)
        self.enroll(inv, INV_PW)
        self.assertEqual(inv.get("/api/cases").status_code, 200)

    def test_disable_blocked_when_required_and_admin_reset(self):
        c, _ = self.login()
        secret, codes = self.enroll(c)
        # Admin required by default policy -> cannot disable.
        code = security.totp_code(secret, at=time.time() + 30)
        r = c.post("/api/auth/totp/disable",
                   json={"password": ADMIN_PW, "code": code})
        self.assertEqual(r.status_code, 400)
        # Investigator (not required) can disable with password+code.
        inv, _ = self.login("inv14", INV_PW)
        isecret, _ = self.enroll(inv, INV_PW)
        icode = security.totp_code(isecret, at=time.time() + 30)
        r = inv.post("/api/auth/totp/disable",
                     json={"password": INV_PW, "code": icode})
        self.assertEqual(r.status_code, 200, r.text)
        # Admin reset clears 2FA and revokes sessions.
        self.enroll(inv, INV_PW)
        with db.connect() as conn:
            inv_id = conn.execute(
                "SELECT id FROM users WHERE username='inv14'"
            ).fetchone()["id"]
        r = c.post(f"/api/users/{inv_id}/reset-2fa")
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(inv.get("/api/me").json()["user"], None)
        _, body = self.login("inv14", INV_PW)
        self.assertNotIn("requires_2fa", body)

    def test_viewer_cannot_change_policy_or_backup(self):
        v, _ = self.login("view14", "view-password-123")
        self.assertEqual(v.put("/api/settings/security", json={
            "totp_mode": "optional", "grace_days": 7,
            "session_idle_minutes": 480,
            "session_absolute_hours": 168}).status_code, 403)
        self.assertEqual(v.get("/api/admin/backups").status_code, 403)
        self.assertEqual(v.get("/api/admin/integrity").status_code, 403)
        self.assertEqual(
            v.post("/api/admin/backups", json={}).status_code, 403)

    def test_secrets_not_in_audit(self):
        c, _ = self.login()
        secret, codes = self.enroll(c)
        with db.connect() as conn:
            details = " ".join(
                r["details"] or "" for r in conn.execute(
                    "SELECT details FROM audit_log").fetchall())
        self.assertNotIn(secret, details)
        for code in codes:
            self.assertNotIn(code, details)


class BackupFlow(Base):
    def test_encrypted_roundtrip_and_wrong_passphrase(self):
        c, _ = self.login()
        case = c.post("/api/cases", json={"title": "Υπόθεση backup"}).json()
        meta = c.post("/api/admin/backups",
                      json={"passphrase": "correct horse battery"}).json()
        self.assertTrue(meta["encrypted"])
        self.assertTrue(meta["includes_settings_secret"])
        data = c.get(
            f"/api/admin/backups/{meta['filename']}/download").content
        # Wrong passphrase preview fails.
        r = c.post("/api/admin/backups/preview",
                   files={"file": ("b.osintbak", io.BytesIO(data))},
                   data={"passphrase": "wrong passphrase here"})
        self.assertEqual(r.status_code, 400)
        # Correct preview verifies manifest.
        r = c.post("/api/admin/backups/preview",
                   files={"file": ("b.osintbak", io.BytesIO(data))},
                   data={"passphrase": "correct horse battery"})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertTrue(r.json()["manifest_ok"])
        # Delete the case, restore, case returns; session cleared.
        with db.connect() as conn:
            conn.execute("DELETE FROM cases WHERE id=?", (case["id"],))
        r = c.post("/api/admin/backups/restore",
                   files={"file": ("b.osintbak", io.BytesIO(data))},
                   data={"passphrase": "correct horse battery",
                         "confirm": "RESTORE"})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertTrue(r.json()["pre_restore_backup"])
        c2, _ = self.login()
        titles = [x["title"] for x in c2.get("/api/cases").json()]
        self.assertIn("Υπόθεση backup", titles)

    def test_unencrypted_excludes_secret_and_tamper_detected(self):
        c, _ = self.login()
        meta = c.post("/api/admin/backups", json={"passphrase": ""}).json()
        self.assertFalse(meta["encrypted"])
        self.assertFalse(meta["includes_settings_secret"])
        data = bytearray(c.get(
            f"/api/admin/backups/{meta['filename']}/download").content)
        header, zip_bytes = backup_mod.parse_backup(bytes(data))
        self.assertNotIn(".settings_secret",
                         [m["path"] for m in header["manifest"]])
        # Tamper with payload -> manifest hash mismatch.
        data[-20] ^= 0xFF
        r = c.post("/api/admin/backups/preview",
                   files={"file": ("b.osintbak", io.BytesIO(bytes(data)))},
                   data={"passphrase": ""})
        self.assertEqual(r.status_code, 400)

    def test_scheduled_backup_and_prune(self):
        backup_mod.set_settings(
            {"enabled": True, "interval_hours": 24, "keep": 2,
             "passphrase": "scheduled passphrase"}, "admin14")
        meta = backup_mod.maybe_scheduled_backup()
        self.assertIsNotNone(meta)
        self.assertTrue(meta["encrypted"])
        # Second call inside interval is a no-op.
        self.assertIsNone(backup_mod.maybe_scheduled_backup())
        for _ in range(3):
            backup_mod.create_backup(actor="admin14")
        removed = backup_mod.prune_backups(2)
        self.assertGreaterEqual(removed, 1)
        self.assertEqual(len(backup_mod.list_backups()), 2)

    def test_integrity_report(self):
        c, _ = self.login()
        r = c.get("/api/admin/integrity")
        self.assertEqual(r.status_code, 200)
        body = r.json()
        self.assertEqual(body["version"], "2.31.19")
        names = [x["name_en"] for x in body["checks"]]
        self.assertIn("Database integrity (SQLite)", names)
        self.assertIn("Investigation hashes (SHA-256)", names)


class Hardening(Base):
    def test_csrf_origin_and_headers(self):
        c, _ = self.login()
        r = c.post("/api/cases", json={"title": "x"},
                   headers={"Origin": "https://evil.example"})
        self.assertEqual(r.status_code, 403)
        r = c.post("/api/cases", json={"title": "x"},
                   headers={"Sec-Fetch-Site": "cross-site"})
        self.assertEqual(r.status_code, 403)
        headers = c.get("/api/health").headers
        self.assertIn("frame-ancestors 'none'",
                      headers["content-security-policy"])
        self.assertIn("object-src 'none'",
                      headers["content-security-policy"])
        self.assertEqual(headers["x-frame-options"], "DENY")
        self.assertIn("camera=()", headers["permissions-policy"])
        self.assertEqual(headers["cache-control"], "no-store")

    def test_session_idle_expiry_and_revoke_others(self):
        c, _ = self.login()
        c2, _ = self.login()
        sessions = c.get("/api/auth/sessions").json()["sessions"]
        self.assertEqual(len(sessions), 2)
        r = c.post("/api/auth/sessions/revoke-others")
        self.assertEqual(r.json()["revoked"], 1)
        self.assertEqual(c2.get("/api/me").json()["user"], None)
        # Idle expiry: backdate last_seen beyond policy.
        with db.connect() as conn:
            conn.execute(
                "UPDATE sessions SET last_seen_at='2000-01-01T00:00:00Z'")
        self.assertEqual(c.get("/api/me").json()["user"], None)

    def test_password_policy_strength(self):
        with self.assertRaises(ValueError):
            auth.validate_password("password123")
        with self.assertRaises(ValueError):
            auth.validate_password("aaaaaaaa")
        with self.assertRaises(ValueError):
            auth.validate_password("onlyletters")
        auth.validate_password("correct horse battery staple")

    def test_guide_parity_and_version(self):
        el = guide.guide_view("el")
        en = guide.guide_view("en")
        self.assertEqual(el["version"], "2.31.19")
        self.assertEqual([s["id"] for s in el["sections"]],
                         [s["id"] for s in en["sections"]])
        self.assertIn("security-2fa-backup",
                      [s["id"] for s in el["sections"]])
        for a, b in zip(el["sections"], en["sections"]):
            self.assertEqual([x["type"] for x in a["blocks"]],
                             [x["type"] for x in b["blocks"]], a["id"])

    def test_frontend_has_2fa_ui(self):
        js = (ROOT / "static/app.js").read_text(encoding="utf-8")
        html = (ROOT / "static/index.html").read_text(encoding="utf-8")
        self.assertIn("auth2fabox", html)
        self.assertIn("/api/auth/login/2fa", js)
        self.assertIn("/api/admin/backups", js)
        self.assertIn("totp_title", js)
        # v2.15.0: banner button + visible enrollment card with steps
        self.assertIn("banner_totp_btn", js)
        self.assertIn("gotoTotpEnrollment", js)
        self.assertIn("totp_enroll_now", js)
        self.assertIn("totpcard", js)
        self.assertIn("totp_step1", js)
        self.assertIn("totp_download_codes", js)
        css = (ROOT / "static/styles.css").read_text(encoding="utf-8")
        self.assertIn(".banner-btn", css)
        self.assertIn(".totp-card", css)

    def test_qr_svg_not_cropped(self):
        # v2.15.0 regression: segno SVG has no viewBox, so CSS resizing
        # clipped the code. Root tag must carry a square viewBox, no
        # fixed pixel size, and the CSS box must stay square.
        import re as _re
        uri = security.otpauth_uri("qrtest", "JBSWY3DPEHPK3PXP" * 2)
        svg = security.qr_svg(uri)
        self.assertTrue(svg.startswith("<svg"), svg[:80])
        root = svg.split(">", 1)[0]
        m = _re.search(r'viewBox="0 0 (\d+) (\d+)"', root)
        self.assertIsNotNone(m, root)
        self.assertEqual(m.group(1), m.group(2))  # square
        self.assertNotIn("width=", root)
        self.assertNotIn("height=", root)
        # Quiet zone: background rect spans the full viewBox and the
        # first dark module starts >= 4 modules in (border=4, scale=8).
        size = int(m.group(1))
        self.assertIn(f'd="M0 0h{size // 8}v{size // 8}h-{size // 8}z"', svg)
        first = _re.search(r'class="qrline"[^>]*d="M(\d+) ', svg)
        self.assertIsNotNone(first)
        self.assertGreaterEqual(int(first.group(1)), 4)
        css = (ROOT / "static/styles.css").read_text(encoding="utf-8")
        qrbox = _re.search(r"\.qrbox \{([^}]*)\}", css).group(1)
        self.assertIn("aspect-ratio: 1 / 1", qrbox)
        self.assertIn("min(320px, 90vw)", qrbox)
        self.assertNotIn("overflow: hidden", qrbox)
        qrsvg = _re.search(r"\.qrbox svg \{([^}]*)\}", css).group(1)
        self.assertIn("width: 100%", qrsvg)
        self.assertIn("height: 100%", qrsvg)


class AuditFixes(Base):
    def test_restricted_case_not_in_seen_before_or_audit(self):
        admin, _ = self.login()
        case = admin.post("/api/cases", json={"title": "Μυστική"}).json()
        # Restrict the case to admin only via a member, add investigation.
        admin.post(f"/api/cases/{case['id']}/members",
                   json={"username": "view14", "role": "viewer"})
        result = {"type": "email", "target": "secret@example.com",
                  "summary": "x", "sections": [], "sources": [],
                  "entities": []}
        main.store_investigation(result, case["id"], "ανεπιβεβαίωτο",
                                 "admin14")
        inv, _ = self.login("inv14", INV_PW)
        seen = main.seen_before("email", "secret@example.com",
                                actor="inv14")
        self.assertEqual(seen, [])
        audit = inv.get("/api/audit").json()
        self.assertFalse(any(a.get("case_id") == case["id"]
                             for a in audit))
        # Global security events (NULL case, other actor) hidden.
        self.assertFalse(any(a["action"] == "login"
                             and a["actor"] == "admin14" for a in audit))

    def test_csv_formula_and_safe_href(self):
        from app import collab, reports
        self.assertEqual(collab._csv_safe("=2+5"), "'=2+5")
        self.assertEqual(collab._csv_safe("normal"), "normal")
        self.assertEqual(reports.safe_href("javascript:alert(1)"), "")
        self.assertEqual(reports.safe_href("https://example.com"),
                         "https://example.com")

    def test_body_size_limit(self):
        c, _ = self.login()
        r = c.post("/api/cases", content=b"x" * (5 * 1024 * 1024),
                   headers={"Content-Type": "application/json"})
        self.assertEqual(r.status_code, 413)

    def test_username_charset(self):
        with self.assertRaises(ValueError):
            auth.create_user("bad name!", "valid-password-123",
                             "investigator")


if __name__ == "__main__":
    unittest.main()
