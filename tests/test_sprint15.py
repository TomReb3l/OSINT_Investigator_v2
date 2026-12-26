"""v2.15.0: sidebar accordion toggle + investigation guidance engine."""
import json
import os
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="osint-test15-"))
os.environ.setdefault("AUTH_ENABLED", "true")
os.environ["MONITORING_SCHEDULER"] = "false"

from fastapi.testclient import TestClient  # noqa: E402

from app import auth, db, guidance, guide, main  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
ADMIN_PW = "admin-password-123"


class Base(unittest.TestCase):
    def setUp(self):
        self._old = os.environ.get("DATA_DIR")
        self.tmp = tempfile.mkdtemp(prefix="osint-sprint15-")
        os.environ["DATA_DIR"] = self.tmp
        db.init_db()
        main._rate.clear()
        auth.create_user("admin15", ADMIN_PW, "admin")
        auth.create_user("inv15", "inv-password-123", "investigator")
        auth.create_user("view15", "view-password-123", "viewer")

    def tearDown(self):
        if self._old is None:
            os.environ.pop("DATA_DIR", None)
        else:
            os.environ["DATA_DIR"] = self._old

    def login(self, username="admin15", password=ADMIN_PW):
        c = TestClient(main.app)
        r = c.post("/api/auth/login",
                   json={"username": username, "password": password})
        self.assertEqual(r.status_code, 200, r.text)
        return c

    def make_case(self, c, title="Υπόθεση καθοδήγησης", template=""):
        body = {"title": title, "legal_basis": "δοκιμή"}
        if template:
            body["template_id"] = template
        r = c.post("/api/cases", json=body)
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()["id"]

    def add_inv(self, case_id, type_, target, result=None, **kw):
        result = result or {"target": target, "type": type_,
                            "summary": "δοκιμή", "sections": [],
                            "entities": [], "sources": []}
        with db.connect() as conn:
            cur = conn.execute(
                "INSERT INTO investigations (case_id, target, type, "
                "confidence, result_json, sources_json, sha256, "
                "created_by, created_at, normalized_target, watched, "
                "manual_checks_json, starred_findings_json) VALUES "
                "(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (case_id, target, type_, kw.get("confidence", "πιθανό"),
                 json.dumps(result, ensure_ascii=False), "[]",
                 db.canonical_hash(result), "admin15", db.utcnow(),
                 target.lower(), 1 if kw.get("watched") else 0,
                 json.dumps(kw.get("manual_checks", [])),
                 json.dumps(kw.get("starred", []))))
            return cur.lastrowid

    def add_pivot(self, case_id, type_, value, status="pending"):
        with db.connect() as conn:
            cur = conn.execute(
                "INSERT INTO pivots (case_id, type, value, normalized, "
                "status, created_by, created_at, updated_at) VALUES "
                "(?,?,?,?,?,?,?,?)",
                (case_id, type_, value, value.lower(), status,
                 "admin15", db.utcnow(), db.utcnow()))
            return cur.lastrowid

    def guidance(self, c, case_id, **params):
        params.setdefault("lang", "el")  # public default is EN; Greek assertions
        qs = "&".join(f"{k}={v}" for k, v in params.items())
        r = c.get(f"/api/cases/{case_id}/guidance" + (f"?{qs}" if qs else ""))
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()

    @staticmethod
    def rules(data):
        return [s["rule"] for s in data["suggestions"]]


class AccordionToggle(unittest.TestCase):
    def test_sidebar_arrow_toggles_closed(self):
        js = (ROOT / "static" / "app.js").read_text(encoding="utf-8")
        self.assertIn(
            'openAcc === head.dataset.accToggle ? "" : '
            'head.dataset.accToggle', js)
        # all-closed state is remembered across reloads
        self.assertIn('"cases", "search", "recent", "export", ""', js)
        # native <details> collapsibles toggle by themselves; the case
        # form toggle was already a real toggle
        self.assertIn('$("caseform").classList.toggle("hidden")', js)

    def test_scroll_to_result_no_recursion(self):
        js = (ROOT / "static" / "app.js").read_text(encoding="utf-8")
        body = js.split("function scrollToResult() {")[1].split("}")[0]
        self.assertNotIn("scrollToResult()", body)


class GuidanceRules(Base):
    def test_empty_case_start_and_template(self):
        c = self.login()
        case_id = self.make_case(c)
        data = self.guidance(c, case_id)
        self.assertEqual(data["engine"], "rules")
        self.assertIn("start_first", self.rules(data))
        self.assertIn("start_template", self.rules(data))
        self.assertLess(data["progress"]["percent"], 30)
        self.assertTrue(data["warnings"])

    def test_phone_foritotita_and_plate_opencar_gaps(self):
        c = self.login()
        case_id = self.make_case(c, template="fraud")
        self.add_inv(case_id, "phone", "+306971234567", result={
            "target": "+306971234567", "type": "phone", "summary": "x",
            "sections": [], "entities": [], "sources": [],
            "foritotita": {"national": "6971234567",
                           "url": "https://www.foritotita.gr/"}})
        self.add_inv(case_id, "plate", "ΙΥΑ-1234", result={
            "target": "ΙΥΑ-1234", "type": "plate", "summary": "x",
            "sections": [], "entities": [], "sources": [],
            "opencar": {"plate": "ΙΥΑ1234", "url": "https://example.gr"}})
        data = self.guidance(c, case_id)
        self.assertIn("phone_foritotita", self.rules(data))
        self.assertIn("plate_opencar", self.rules(data))
        top = data["suggestions"][0]
        self.assertEqual(top["priority"], 1)
        # recording the manual check closes the gap
        with db.connect() as conn:
            conn.execute(
                "UPDATE investigations SET manual_checks_json=? "
                "WHERE case_id=?",
                (json.dumps([{"source": "foritotita"}]), case_id))
        data = self.guidance(c, case_id)
        self.assertNotIn("phone_foritotita", self.rules(data))
        self.assertNotIn("plate_opencar", self.rules(data))

    def test_email_domain_wallet_image_gaps(self):
        c = self.login()
        case_id = self.make_case(c)
        self.add_inv(case_id, "email", "nikos@private-shop.gr")
        self.add_inv(case_id, "wallet", "bc1qexamplewallet")
        self.add_inv(case_id, "image", "photo.jpg", result={
            "target": "photo.jpg", "type": "image",
            "summary": "JPEG 800×600 · χωρίς GPS", "sections": [],
            "entities": [], "sources": []})
        self.add_inv(case_id, "domain", "private-shop.gr", result={
            "target": "private-shop.gr", "type": "domain", "summary": "x",
            "sections": [], "sources": [],
            "entities": [{"type": "ip", "value": "203.0.113.7"}]})
        rules = self.rules(self.guidance(c, case_id))
        for expected in ("email_username", "wallet_watch",
                         "image_reverse", "domain_ip", "domain_capture"):
            self.assertIn(expected, rules)

    def test_pending_pivots_ranked_by_type_value(self):
        c = self.login()
        case_id = self.make_case(c)
        self.add_inv(case_id, "domain", "example-shop.gr")
        self.add_pivot(case_id, "ip", "203.0.113.9")
        self.add_pivot(case_id, "email", "info@example-shop.gr")
        data = self.guidance(c, case_id)
        pivots = [s for s in data["suggestions"]
                  if s["rule"] == "pending_pivot"]
        self.assertEqual(pivots[0]["action"]["type"], "email")
        self.assertEqual(pivots[0]["action"]["kind"], "pivot")
        scores = [s["score"] for s in data["suggestions"]]
        self.assertEqual(scores, sorted(scores, reverse=True))

    def test_probable_profiles_warning(self):
        c = self.login()
        case_id = self.make_case(c)
        items = [{"label": f"p{i}", "value": "πιθανό",
                  "status": "possible"} for i in range(4)]
        self.add_inv(case_id, "username", "someuser", result={
            "target": "someuser", "type": "username", "summary": "x",
            "sections": [{"title": "s", "items": items, "links": []}],
            "entities": [], "sources": []})
        data = self.guidance(c, case_id)
        sug = next(s for s in data["suggestions"]
                   if s["rule"] == "username_verify")
        self.assertIn("Μην ταυτοποιείς", sug["warning"])

    def test_playbook_adapts_to_done_steps(self):
        c = self.login()
        case_id = self.make_case(c, template="vehicle")
        self.add_inv(case_id, "plate", "ΙΥΑ-1234",
                     manual_checks=[{"source": "opencar"}])
        data = self.guidance(c, case_id)
        self.assertEqual(data["playbook"]["scenario"], "vehicle")
        steps = {s["id"]: s["done"] for s in data["playbook"]["steps"]}
        self.assertTrue(steps["plate"])
        self.assertFalse(steps["vin"])
        self.assertEqual(data["next_playbook_step"]["id"], "vin")

    def test_wizard_plan_goal_have_urgency(self):
        c = self.login()
        case_id = self.make_case(c, template="missing")
        self.add_inv(case_id, "username", "missinguser")
        data = self.guidance(c, case_id, goal="location",
                             urgency="critical", have="phone,image")
        self.assertIsNotNone(data["plan"])
        self.assertEqual(data["plan"]["goal"], "location")
        plan_rules = [s["rule"] for s in data["plan"]["steps"]]
        self.assertIn("wizard_have", plan_rules)
        self.assertTrue(any("αρμόδιες αρχές" in w
                            for w in data["warnings"]))
        self.assertLessEqual(len(data["plan"]["steps"]), 7)

    def test_dismiss_snooze_done_restore_memory(self):
        c = self.login()
        case_id = self.make_case(c)
        self.add_inv(case_id, "wallet", "bc1qexamplewallet")
        data = self.guidance(c, case_id)
        sug = next(s for s in data["suggestions"]
                   if s["rule"] == "wallet_watch")
        r = c.post(f"/api/cases/{case_id}/guidance/dismiss",
                   json={"key": sug["key"], "state": "dismissed"})
        self.assertEqual(r.status_code, 200, r.text)
        data = self.guidance(c, case_id)
        self.assertNotIn("wallet_watch", self.rules(data))
        self.assertEqual(len(data["dismissed"]), 1)
        # audit recorded
        with db.connect() as conn:
            actions = [r[0] for r in conn.execute(
                "SELECT action FROM audit_log WHERE case_id=?",
                (case_id,)).fetchall()]
        self.assertIn("guidance_dismissed", actions)
        r = c.post(f"/api/cases/{case_id}/guidance/restore",
                   json={"key": sug["key"]})
        self.assertTrue(r.json()["ok"])
        self.assertIn("wallet_watch",
                      self.rules(self.guidance(c, case_id)))
        # snooze also hides
        c.post(f"/api/cases/{case_id}/guidance/dismiss",
               json={"key": sug["key"], "state": "snoozed",
                     "snooze_days": 7})
        self.assertNotIn("wallet_watch",
                         self.rules(self.guidance(c, case_id)))

    def test_permissions_viewer_read_only(self):
        c = self.login()
        case_id = self.make_case(c)
        viewer = self.login("view15", "view-password-123")
        # strict privacy: no read before explicit share
        self.assertEqual(
            viewer.get(f"/api/cases/{case_id}/guidance").status_code, 403)
        r = c.post(f"/api/cases/{case_id}/members",
                   json={"username": "view15", "role": "viewer"})
        self.assertEqual(r.status_code, 200, r.text)
        data = self.guidance(viewer, case_id)  # shared read allowed
        self.assertEqual(data["case_id"], case_id)
        r = viewer.post(f"/api/cases/{case_id}/guidance/dismiss",
                        json={"key": "x:y", "state": "dismissed"})
        self.assertEqual(r.status_code, 403)
        anon = TestClient(main.app)
        self.assertEqual(
            anon.get(f"/api/cases/{case_id}/guidance").status_code, 401)

    def test_restricted_case_not_leaked(self):
        c = self.login()
        case_id = self.make_case(c)
        r = c.post(f"/api/cases/{case_id}/members",
                   json={"username": "inv15", "role": "editor"})
        self.assertEqual(r.status_code, 200, r.text)
        viewer = self.login("view15", "view-password-123")
        self.assertEqual(
            viewer.get(f"/api/cases/{case_id}/guidance").status_code, 403)

    def test_english_guidance_and_demo(self):
        c = self.login()
        r = c.post("/api/cases/demo")
        self.assertEqual(r.status_code, 200, r.text)
        case_id = r.json()["id"]
        data = self.guidance(c, case_id, lang="en")
        self.assertEqual(data["lang"], "en")
        self.assertTrue(data["suggestions"])
        self.assertTrue(all(s["title"] for s in data["suggestions"]))
        self.assertGreater(data["progress"]["percent"], 0)
        self.assertEqual(data["stats"]["investigations"], 5)

    def test_frontend_guidance_panel(self):
        js = (ROOT / "static" / "app.js").read_text(encoding="utf-8")
        html = (ROOT / "static" / "index.html").read_text(encoding="utf-8")
        css = (ROOT / "static" / "styles.css").read_text(encoding="utf-8")
        self.assertIn('id="guidancebox"', html)
        self.assertIn("data-guidance-case", js)
        self.assertIn("guidance_stuck", js)
        self.assertIn("/guidance/dismiss", js)
        self.assertIn(".guidance-panel", css)
        self.assertIn("min-height: 48px", css)

    def test_guide_section_parity_and_version(self):
        el = guide.guide_view("el")
        en = guide.guide_view("en")
        self.assertEqual(el["version"], "2.31.21")
        self.assertEqual([s["id"] for s in el["sections"]],
                         [s["id"] for s in en["sections"]])
        for a, b in zip(el["sections"], en["sections"]):
            self.assertEqual([x["type"] for x in a["blocks"]],
                             [x["type"] for x in b["blocks"]], a["id"])
        self.assertIn("guidance", [s["id"] for s in el["sections"]])
        c = self.login()
        self.assertEqual(c.get("/api/health").json()["version"], "2.31.21")

    def test_guide_first_steps_start_with_2fa_and_welcome(self):
        for lang, needle in (("el", "ΕΝΕΡΓΟΠΟΙΗΣΗ 2FA"),
                             ("en", "ENABLE 2FA")):
            view = guide.guide_view(lang)
            first = next(s for s in view["sections"]
                         if s["id"] == "first-steps")
            text = str(first["blocks"])
            self.assertIn(needle, text)
            # 2FA step comes before the first investigation step.
            self.assertLess(text.index(needle),
                            text.index("DEMO"))
        js = (ROOT / "static" / "app.js").read_text(encoding="utf-8")
        self.assertIn("welcome_2fa_body", js)
        self.assertIn("welcomeNeeds2fa", js)
        self.assertIn("gotoTotpEnrollment()", js)


if __name__ == "__main__":
    unittest.main()
