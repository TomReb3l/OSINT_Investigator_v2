"""Sprint 9 v2.9.0: monitoring, notifications, dashboard, in-app guide."""
import asyncio
import json
import os
import re
import tempfile
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="osint-test9-"))
os.environ.setdefault("AUTH_ENABLED", "true")
for _env in ("SMTP_HOST", "SMTP_USER", "SMTP_PASS", "SMTP_FROM", "SMTP_TO",
             "SETTINGS_SECRET"):
    os.environ.pop(_env, None)

from fastapi.testclient import TestClient  # noqa: E402

from app import auth, db, guide, main, monitoring  # noqa: E402

GREEK = re.compile(r"[Ͱ-Ͽ]")


class Sprint9Base(unittest.TestCase):
    def setUp(self):
        self._old = os.environ.get("DATA_DIR")
        self.tmp = tempfile.mkdtemp(prefix="osint-sprint9-")
        os.environ["DATA_DIR"] = self.tmp
        db.init_db()
        main._rate.clear()
        auth.create_user("admin9", "admin-password-123", "admin")
        auth.create_user("inv9", "inv-password-123", "investigator")
        auth.create_user("view9", "view-password-123", "viewer")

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

    def watched_iban(self, client):
        case = client.post("/api/cases", json={"title": "Watch case"}).json()
        inv = client.post("/api/investigate", json={
            "target": "GR1601101250000000012300695",
            "case_id": case["id"]}).json()
        client.put(f"/api/investigations/{inv['id']}/watch",
                   json={"value": True})
        return case, inv


def changed_result(target, bank="Άλλη Τράπεζα"):
    return {"target": target, "type": "iban", "lang": "el",
            "summary": "changed",
            "sections": [{"title": "IBAN", "items": [
                {"label": "Τράπεζα", "value": bank},
                {"label": "Χρόνος ελέγχου", "value": "2026-12-19T10:00:00Z"}],
                "links": []}],
            "caveats": [], "sources": [], "entities": []}


class GuideTests(Sprint9Base):
    def test_guide_parity_and_coverage(self):
        ids = [s["id"] for s in guide.SECTIONS]
        self.assertEqual(len(ids), len(set(ids)))
        for required in ("welcome", "limits", "confidence", "target-types",
                         "profiles", "modules", "graph", "correlations",
                         "watch", "evidence", "dossier", "manual-flows",
                         "social", "email-social", "api-keys",
                         "maltego-spiderfoot", "roles", "mobile-local",
                         "troubleshooting", "faq", "whats-new"):
            self.assertIn(required, ids)
        for section in guide.SECTIONS:
            self.assertEqual(
                [b[0] for b in section["el"]["blocks"]],
                [b[0] for b in section["en"]["blocks"]], section["id"])
            self.assertTrue(section["el"]["title"])
            self.assertTrue(section["en"]["title"])
        en_blob = json.dumps(guide.guide_view("en"), ensure_ascii=False)
        # Greek remains only in examples/names (transliteration, plate).
        self.assertLess(len(GREEK.findall(en_blob)), 120)
        el = guide.guide_view("el")
        self.assertEqual(el["version"], "2.31.18")
        api_section = next(s for s in el["sections"]
                           if s["id"] == "api-keys")
        links = [b for b in api_section["blocks"] if b["type"] == "links"]
        urls = [l["url"] for l in links[0]["content"]]
        self.assertTrue(any("shodan" in u for u in urls))
        self.assertTrue(any("virustotal" in u for u in urls))

    def test_guide_api_and_first_login_flag(self):
        c = self.client("inv9", "inv-password-123")
        me = c.get("/api/me").json()
        self.assertTrue(me["guide_should_show"])
        self.assertEqual(me["version"], "2.31.18")
        r = c.get("/api/guide?lang=en")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["lang"], "en")
        self.assertGreaterEqual(len(r.json()["sections"]), 20)
        r = c.post("/api/guide/seen")
        self.assertEqual(r.status_code, 200)
        self.assertFalse(c.get("/api/me").json()["guide_should_show"])
        # Major upgrade shows it again; patch does not.
        self.assertTrue(monitoring.guide_should_show("inv9", "2.18.1"))
        self.assertFalse(monitoring.guide_should_show("inv9", "2.31.15"))
        anon = TestClient(main.app)
        self.assertEqual(anon.get("/api/guide").status_code, 401)

    def test_frontend_guide_assets(self):
        html = Path("static/index.html").read_text(encoding="utf-8")
        js = Path("static/app.js").read_text(encoding="utf-8")
        css = Path("static/styles.css").read_text(encoding="utf-8")
        for marker in ('id="guidebtn"', 'id="guidepanel"', 'id="guidesearch"',
                       'id="welcomepanel"', 'id="notifbtn"',
                       'id="section-dashboard"'):
            self.assertIn(marker, html)
        for marker in ("openGuide", "loadNotifications", "loadDashboard",
                       "loadMonitoring", "loadSmtp"):
            self.assertIn(marker, js)
        self.assertIn("@media print", css)
        self.assertIn("printing-guide", css)


class MonitoringTests(Sprint9Base):
    def test_meaningful_diff_ignores_noise_and_unknown(self):
        old = {"sections": [{"title": "X", "items": [
            {"label": "Τράπεζα", "value": "Α"},
            {"label": "Χρόνος ελέγχου", "value": "t1"},
            {"label": "DNS", "value": "1.2.3.4"}]}]}
        new = {"sections": [{"title": "X", "items": [
            {"label": "Τράπεζα", "value": "Α"},
            {"label": "Χρόνος ελέγχου", "value": "t2"},
            {"label": "DNS", "value": "άγνωστο — η πηγή δεν απάντησε"}]}]}
        self.assertEqual(monitoring.meaningful_diff(old, new), [])
        new2 = {"sections": [{"title": "X", "items": [
            {"label": "Τράπεζα", "value": "Β"}]}]}
        diff = monitoring.meaningful_diff(old, new2)
        self.assertEqual(len(diff), 1)
        self.assertEqual(diff[0]["after"], "Β")

    def test_settings_validation_and_permissions(self):
        admin = self.client("admin9", "admin-password-123")
        inv = self.client("inv9", "inv-password-123")
        r = inv.get("/api/settings/monitoring")
        self.assertEqual(r.status_code, 200)
        self.assertFalse(r.json()["can_edit"])
        self.assertEqual(inv.put("/api/settings/monitoring", json={
            "enabled": True, "interval_hours": 6,
            "max_per_cycle": 5}).status_code, 403)
        r = admin.put("/api/settings/monitoring", json={
            "enabled": True, "interval_hours": 5, "max_per_cycle": 5})
        self.assertEqual(r.status_code, 400)
        r = admin.put("/api/settings/monitoring", json={
            "enabled": False, "interval_hours": 12, "max_per_cycle": 7})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["interval_hours"], 12)
        self.assertFalse(r.json()["enabled"])

    def test_cycle_notifies_dedupes_and_dashboard(self):
        admin = self.client("admin9", "admin-password-123")
        case, inv = self.watched_iban(admin)

        async def changed(target, type_=None, lang="el", profile=None):
            return changed_result(target)

        with mock.patch.object(main.lookups, "investigate", changed):
            r = admin.post("/api/settings/monitoring/run-now")
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["checked"], 1)
        self.assertEqual(r.json()["changed"], 1)
        # v2.21.0 strict privacy: only entitled users notified. The case
        # belongs to admin, so the unshared investigator gets nothing.
        self.assertEqual(admin.get("/api/notifications").json()["unread"], 1)
        inv_c = self.client("inv9", "inv-password-123")
        self.assertEqual(inv_c.get("/api/notifications").json()["unread"], 0)
        view_c = self.client("view9", "view-password-123")
        self.assertEqual(view_c.get("/api/notifications").json()["unread"], 0)
        notif = admin.get("/api/notifications").json()["notifications"][0]
        self.assertEqual(notif["investigation_id"], inv["id"])
        self.assertIn("Αλλαγή", notif["title_el"])
        # Same change again: watch check stored, notification deduped.
        with mock.patch.object(main.lookups, "investigate", changed):
            r = admin.post("/api/settings/monitoring/run-now")
        self.assertEqual(r.json()["changed"], 1)
        self.assertEqual(admin.get("/api/notifications").json()["unread"], 1)
        # Mark read / read-all.
        r = admin.post(f"/api/notifications/{notif['id']}/read")
        self.assertEqual(r.json()["unread"], 0)
        r = inv_c.post("/api/notifications/read-all")
        self.assertEqual(r.json()["unread"], 0)
        # Dashboard shows the change.
        dash = admin.get("/api/dashboard").json()
        self.assertTrue(dash["changes"])
        self.assertEqual(dash["changes"][0]["investigation_id"], inv["id"])
        self.assertTrue(dash["recent_cases"])
        self.assertIn("monitoring", dash)

    def test_no_change_no_notification_and_due_logic(self):
        admin = self.client("admin9", "admin-password-123")
        case, inv = self.watched_iban(admin)
        due = monitoring.due_investigations(6, 20)
        self.assertEqual([d["id"] for d in due], [inv["id"]])

        async def same(target, type_=None, lang="el", profile=None):
            detail = admin.get(f"/api/investigations/{inv['id']}").json()
            return detail["result"]

        with mock.patch.object(main.lookups, "investigate", same):
            r = admin.post("/api/settings/monitoring/run-now")
        self.assertEqual(r.json()["changed"], 0)
        self.assertEqual(admin.get("/api/notifications").json()["unread"], 0)
        # Just checked: not due again within the interval.
        self.assertEqual(monitoring.due_investigations(6, 20), [])

    def test_scheduler_single_flight_and_disabled(self):
        monitoring.set_settings(False, 6, 20, "admin9")
        result = asyncio.run(monitoring.run_cycle(actor="test"))
        self.assertEqual(result.get("skipped"), "disabled")
        result = asyncio.run(monitoring.run_cycle(actor="test", force=True))
        self.assertIn("checked", result)


class SmtpTests(Sprint9Base):
    def test_smtp_settings_masking_and_no_leak(self):
        admin = self.client("admin9", "admin-password-123")
        inv = self.client("inv9", "inv-password-123")
        self.assertEqual(inv.get("/api/settings/smtp").status_code, 403)
        secret = "smtp-secret-password-9876"
        r = admin.put("/api/settings/smtp", json={
            "enabled": True, "host": "smtp.example.com", "port": 587,
            "username": "alerts@example.com", "password": secret,
            "from_addr": "alerts@example.com", "to_addr": "team@example.com",
            "use_tls": True, "app_url": "https://example.com:8443"})
        self.assertEqual(r.status_code, 200, r.text)
        body = r.text
        self.assertNotIn(secret, body)
        self.assertTrue(r.json()["password_configured"])
        self.assertEqual(r.json()["password_masked"], "…9876")
        self.assertEqual(monitoring.smtp_password(), secret)
        with db.connect() as conn:
            audit_blob = " ".join(
                str(row[0]) for row in conn.execute(
                    "SELECT details FROM audit_log").fetchall())
            settings_blob = " ".join(
                str(row[0]) for row in conn.execute(
                    "SELECT value FROM app_settings").fetchall())
        self.assertNotIn(secret, audit_blob)
        self.assertNotIn(secret, settings_blob)
        # Test e-mail with mocked SMTP: honest sent status, minimal body.
        sent = {}

        class FakeSMTP:
            def __init__(self, host, port, timeout=None):
                sent["host"] = host

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def starttls(self, context=None):
                sent["tls"] = True

            def login(self, user, password):
                sent["login"] = user

            def send_message(self, msg):
                sent["subject"] = msg["Subject"]
                sent["body"] = msg.get_content()

        with mock.patch.object(monitoring.smtplib, "SMTP", FakeSMTP):
            r = admin.post("/api/settings/smtp/test")
        self.assertTrue(r.json()["ok"], r.text)
        self.assertNotIn(secret, sent["body"])


if __name__ == "__main__":
    unittest.main()
