"""Sprint 13 v2.13.0: case templates, collaboration ACL, STIX/CSV."""
import json
import os
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="osint-test13-"))
os.environ.setdefault("AUTH_ENABLED", "true")
os.environ["MONITORING_SCHEDULER"] = "false"

from fastapi.testclient import TestClient  # noqa: E402

from app import auth, collab, db, guide, main  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


class Base(unittest.TestCase):
    def setUp(self):
        self._old = os.environ.get("DATA_DIR")
        self.tmp = tempfile.mkdtemp(prefix="osint-sprint13-")
        os.environ["DATA_DIR"] = self.tmp
        db.init_db()
        main._rate.clear()
        auth.create_user("admin13", "admin-password-123", "admin")
        auth.create_user("inv13", "inv-password-123", "investigator")
        auth.create_user("inv13b", "inv-password-123", "investigator")
        auth.create_user("view13", "view-password-123", "viewer")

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
        return self.client("admin13", "admin-password-123")

    def make_case(self, c, **kw):
        body = {"title": "Υπόθεση δοκιμής", **kw}
        r = c.post("/api/cases", json=body)
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()


class Templates(Base):
    def test_templates_list_bilingual(self):
        c = self.admin()
        el = c.get("/api/case-templates?lang=el").json()["templates"]
        en = c.get("/api/case-templates?lang=en").json()["templates"]
        ids = [t["id"] for t in el]
        self.assertEqual(ids, [t["id"] for t in en])
        for expected in ("fraud", "missing", "cyber", "vehicle",
                         "extortion", "trafficking", "general"):
            self.assertIn(expected, ids)
        for greek, english in zip(el, en):
            self.assertEqual(greek["name_en"], english["name"])
            self.assertEqual(english["name_el"], greek["name"])
        for t in el + en:
            self.assertTrue(t["description"])
            self.assertTrue(t["checklist"])
            self.assertTrue(t["suggested"])
            self.assertTrue(t["key_entities"])
        missing = next(t for t in el if t["id"] == "missing")
        self.assertTrue(any("αρχές" in w for w in missing["warnings"]))

    def test_create_from_template_checklist_progress(self):
        c = self.admin()
        case = self.make_case(c, template_id="fraud", lang="el")
        self.assertEqual(case["template_id"], "fraud")
        self.assertGreater(case["checklist_progress"]["total"], 5)
        self.assertEqual(case["checklist_progress"]["percent"], 0)
        detail = c.get(f"/api/cases/{case['id']}").json()
        self.assertEqual(detail["checklist"]["total"],
                         case["checklist_progress"]["total"])
        self.assertTrue(any("Σκελετός" in (n["title"] or "")
                            for n in detail["notes"]))
        item = detail["checklist"]["items"][0]
        r = c.put(f"/api/cases/{case['id']}/checklist/{item['id']}",
                  json={"done": True, "note": "έγινε"})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["done"], 1)
        self.assertGreater(r.json()["percent"], 0)
        listed = c.get("/api/cases").json()
        mine = next(x for x in listed if x["id"] == case["id"])
        self.assertEqual(mine["checklist_progress"]["done"], 1)

    def test_checklist_crud_and_custom_template_admin_only(self):
        c = self.admin()
        case = self.make_case(c, template_id="general")
        r = c.post(f"/api/cases/{case['id']}/checklist",
                   json={"label": "Επιπλέον βήμα"})
        self.assertEqual(r.status_code, 200, r.text)
        item_id = r.json()["id"]
        r = c.delete(f"/api/cases/{case['id']}/checklist/{item_id}")
        self.assertEqual(r.status_code, 200)
        inv = self.client("inv13", "inv-password-123")
        r = inv.post(f"/api/cases/{case['id']}/save-template",
                     json={"name": "Δικό μου"})
        self.assertEqual(r.status_code, 403)
        r = c.post(f"/api/cases/{case['id']}/save-template",
                   json={"name": "Πρότυπο ομάδας"})
        self.assertEqual(r.status_code, 200, r.text)
        templates = c.get("/api/case-templates").json()["templates"]
        custom = [t for t in templates if t["custom"]]
        self.assertEqual(len(custom), 1)
        english = c.get("/api/case-templates?lang=en").json()["templates"]
        self.assertEqual([t["name"] for t in english if t["custom"]], ["Πρότυπο ομάδας"])
        case2 = self.make_case(c, title="Από custom",
                               template_id=custom[0]["id"])
        self.assertGreater(case2["checklist_progress"]["total"], 0)

    def test_unknown_template_rejected(self):
        c = self.admin()
        r = c.post("/api/cases", json={"title": "x",
                                       "template_id": "nope"})
        self.assertEqual(r.status_code, 400)


class Collaboration(Base):
    def test_assignment_history_notification_and_mine_filter(self):
        c = self.admin()
        case = self.make_case(c)
        r = c.put(f"/api/cases/{case['id']}/assignee",
                  json={"assignee": "inv13"})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["assignee"], "inv13")
        self.assertEqual(len(r.json()["assignment_history"]), 1)
        inv = self.client("inv13", "inv-password-123")
        notifs = inv.get("/api/notifications").json()["notifications"]
        self.assertTrue(any(n["kind"] == "case_assigned" for n in notifs))
        mine = inv.get("/api/cases?mine=true").json()
        self.assertIn(case["id"], [x["id"] for x in mine])
        dash = inv.get("/api/dashboard").json()
        self.assertIn(case["id"],
                      [x["id"] for x in dash["assigned_to_me"]])
        self.assertTrue(dash["team_activity"])
        r = c.put(f"/api/cases/{case['id']}/assignee",
                  json={"assignee": "ghost-user"})
        self.assertEqual(r.status_code, 400)

    def test_members_restrict_case_and_viewer_readonly(self):
        c = self.admin()
        case = self.make_case(c, title="Περιορισμένη υπόθεση")
        inv = self.client("inv13", "inv-password-123")
        other = self.client("inv13b", "inv-password-123")
        # v2.21.0 strict privacy: no legacy open access, ever.
        self.assertEqual(other.get(f"/api/cases/{case['id']}").status_code,
                         403)
        self.assertEqual(inv.get(f"/api/cases/{case['id']}").status_code,
                         403)
        r = c.post(f"/api/cases/{case['id']}/members",
                   json={"username": "inv13", "role": "viewer"})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertTrue(r.json()["restricted"])
        # Member viewer: read + comment, no writes.
        self.assertEqual(inv.get(f"/api/cases/{case['id']}").status_code,
                         200)
        self.assertEqual(
            inv.post(f"/api/cases/{case['id']}/checklist",
                     json={"label": "x"}).status_code, 403)
        self.assertEqual(
            inv.put(f"/api/cases/{case['id']}",
                    json={"title": "Αλλαγή"}).status_code, 403)
        self.assertEqual(
            inv.post(f"/api/cases/{case['id']}/comments",
                     json={"body": "σχόλιο"}).status_code, 200)
        # Non-member: no access anywhere.
        self.assertEqual(other.get(f"/api/cases/{case['id']}").status_code,
                         403)
        self.assertNotIn(case["id"],
                         [x["id"] for x in other.get("/api/cases").json()])
        self.assertEqual(
            other.get("/api/search",
                      params={"q": "Περιορισμένη"}).json()["total"], 0)
        palette = other.get("/api/palette",
                            params={"q": "Περιορισμένη"}).json()
        self.assertEqual(palette["results"], [])
        dash = other.get("/api/dashboard").json()
        self.assertNotIn(case["id"],
                         [x["id"] for x in dash["recent_cases"]])
        # Editor member can write.
        c.post(f"/api/cases/{case['id']}/members",
               json={"username": "inv13", "role": "editor"})
        self.assertEqual(
            inv.post(f"/api/cases/{case['id']}/checklist",
                     json={"label": "βήμα"}).status_code, 200)
        # Removing the last member does NOT reopen the case (v2.21.0):
        # it stays private to creator/assignee/admin.
        r = c.delete(f"/api/cases/{case['id']}/members/inv13")
        self.assertTrue(r.json()["restricted"])
        self.assertEqual(other.get(f"/api/cases/{case['id']}").status_code,
                         403)
        self.assertEqual(inv.get(f"/api/cases/{case['id']}").status_code,
                         403)

    def test_global_viewer_stays_readonly(self):
        c = self.admin()
        case = self.make_case(c)
        c.post(f"/api/cases/{case['id']}/members",
               json={"username": "view13", "role": "editor"})
        view = self.client("view13", "view-password-123")
        detail = view.get(f"/api/cases/{case['id']}")
        self.assertEqual(detail.status_code, 200)
        self.assertEqual(detail.json()["case"]["my_level"], "viewer")
        self.assertEqual(
            view.post(f"/api/cases/{case['id']}/comments",
                      json={"body": "x"}).status_code, 403)

    def test_comment_mention_notification(self):
        c = self.admin()
        case = self.make_case(c)
        # strict privacy: share explicitly before the investigator comments
        r = c.post(f"/api/cases/{case['id']}/members",
                   json={"username": "inv13", "role": "editor"})
        self.assertEqual(r.status_code, 200, r.text)
        inv = self.client("inv13", "inv-password-123")
        r = inv.post(f"/api/cases/{case['id']}/comments",
                     json={"body": "δες το @admin13 και @ghost"})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["comment"]["mentioned"], ["admin13"])
        notifs = c.get("/api/notifications").json()["notifications"]
        self.assertTrue(any(n["kind"] == "case_mention" for n in notifs))
        comments = c.get(f"/api/cases/{case['id']}/comments").json()
        self.assertEqual(len(comments["comments"]), 1)


class Exchange(Base):
    def seed_entities(self, c, case_id):
        r = c.post(f"/api/cases/{case_id}/import", json={
            "format": "csv", "confirm": True,
            "content": "type,value,relation,confidence,note\n"
                       "domain,example.com,,probable,κύριο\n"
                       "email,a@example.com,,confirmed,\n"
                       "ip,192.0.2.10,,unverified,\n"})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["created"], 3)

    def test_stix_export_structure_and_roundtrip(self):
        c = self.admin()
        case = self.make_case(c, template_id="cyber")
        self.seed_entities(c, case["id"])
        r = c.get(f"/api/cases/{case['id']}/export/stix")
        self.assertEqual(r.status_code, 200, r.text)
        bundle = r.json()
        self.assertEqual(bundle["type"], "bundle")
        kinds = [o["type"] for o in bundle["objects"]]
        self.assertIn("identity", kinds)
        self.assertIn("report", kinds)
        self.assertIn("indicator", kinds)
        self.assertIn("note", kinds)
        for obj in bundle["objects"]:
            self.assertIn("--", obj["id"])
            if obj["type"] != "bundle":
                self.assertEqual(obj["spec_version"], "2.1")
        patterns = " ".join(o.get("pattern", "")
                            for o in bundle["objects"])
        self.assertIn("example.com", patterns)
        # Roundtrip into a fresh case with preview + dedupe.
        case2 = self.make_case(c, title="Εισαγωγή STIX")
        preview = c.post(f"/api/cases/{case2['id']}/import", json={
            "format": "stix", "confirm": False,
            "content": json.dumps(bundle)}).json()
        self.assertGreaterEqual(preview["entity_count"], 3)
        done = c.post(f"/api/cases/{case2['id']}/import", json={
            "format": "stix", "confirm": True,
            "content": json.dumps(bundle)}).json()
        self.assertGreaterEqual(done["created"], 3)
        again = c.post(f"/api/cases/{case2['id']}/import", json={
            "format": "stix", "confirm": True,
            "content": json.dumps(bundle)}).json()
        self.assertEqual(again["created"], 0)
        self.assertGreater(again["skipped_duplicates"], 0)

    def test_csv_export_import_errors_and_redaction(self):
        c = self.admin()
        case = self.make_case(c)
        self.seed_entities(c, case["id"])
        r = c.get(f"/api/cases/{case['id']}/export/csv")
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.text.startswith(
            "type,value,relation,confidence,note"))
        self.assertIn("example.com", r.text)
        redacted = c.get(
            f"/api/cases/{case['id']}/export/csv?redacted=true").text
        self.assertNotIn("a@example.com", redacted)
        preview = c.post(f"/api/cases/{case['id']}/import", json={
            "format": "csv", "confirm": False,
            "content": "type,value,relation,confidence,note\n"
                       "domain,other.example,,probable,\n"
                       "badtype,x,,,\n"
                       "email,,,,\n"
                       "domain,third.example,,weird,\n"}).json()
        self.assertEqual(preview["entity_count"], 2)
        self.assertGreaterEqual(len(preview["errors"]), 3)
        self.assertTrue(any("Γραμμή 3" in e for e in preview["errors"]))
        bad = c.post(f"/api/cases/{case['id']}/import", json={
            "format": "csv", "confirm": False,
            "content": "foo,bar\n1,2\n"}).json()
        self.assertEqual(bad["entity_count"], 0)
        self.assertTrue(bad["errors"])

    def test_import_requires_case_editor(self):
        c = self.admin()
        case = self.make_case(c)
        c.post(f"/api/cases/{case['id']}/members",
               json={"username": "inv13", "role": "viewer"})
        inv = self.client("inv13", "inv-password-123")
        r = inv.post(f"/api/cases/{case['id']}/import", json={
            "format": "csv", "confirm": True,
            "content": "type,value\ndomain,x.example\n"})
        self.assertEqual(r.status_code, 403)
        # Export is read: viewer member may export.
        self.assertEqual(
            inv.get(f"/api/cases/{case['id']}/export/stix").status_code,
            200)


class GuideAndFrontend(Base):
    def test_guide_section_parity_and_version(self):
        el = guide.guide_view("el")
        en = guide.guide_view("en")
        self.assertEqual(el["version"], "1.9.10")
        self.assertEqual([s["id"] for s in el["sections"]],
                         [s["id"] for s in en["sections"]])
        self.assertIn("templates-collab-stix",
                      [s["id"] for s in el["sections"]])
        for a, b in zip(el["sections"], en["sections"]):
            self.assertEqual([x["type"] for x in a["blocks"]],
                             [x["type"] for x in b["blocks"]], a["id"])

    def test_frontend_assets_and_i18n_parity(self):
        html = (ROOT / "static/index.html").read_text(encoding="utf-8")
        js = (ROOT / "static/app.js").read_text(encoding="utf-8")
        for marker in ('id="case_template"', 'id="case_filter_mine"',
                       'id="exportstix"', 'id="exportcsv"',
                       'id="import_preview"', 'id="collabbox"'):
            self.assertIn(marker, html)
        for marker in ("loadTemplates", "renderCollab", "runImport",
                       "dashboard_team", "template_label"):
            self.assertIn(marker, js)
        # EL/EN key parity for Sprint 13 keys.
        for key in ("template_label", "mine_filter", "collab_title",
                    "stix_export", "import_title", "dashboard_assigned"):
            self.assertEqual(js.count(f"{key}:"), 2, key)

    def test_health_version(self):
        c = self.admin()
        self.assertEqual(c.get("/api/health").json()["version"], "1.9.10")
        self.assertTrue(collab._T)


if __name__ == "__main__":
    unittest.main()
