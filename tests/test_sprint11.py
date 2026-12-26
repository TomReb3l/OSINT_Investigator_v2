"""Sprint 11 v2.11.0: workspace — palette, notes, tags, saved, demo."""
import os
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="osint-test11-"))
os.environ.setdefault("AUTH_ENABLED", "true")
os.environ["MONITORING_SCHEDULER"] = "false"

from fastapi.testclient import TestClient  # noqa: E402

from app import auth, db, guide, main, reports, retention, workspace  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


class Base(unittest.TestCase):
    def setUp(self):
        self._old = os.environ.get("DATA_DIR")
        self.tmp = tempfile.mkdtemp(prefix="osint-sprint11-")
        os.environ["DATA_DIR"] = self.tmp
        db.init_db()
        main._rate.clear()
        auth.create_user("admin11", "admin-password-123", "admin")
        auth.create_user("inv11", "inv-password-123", "investigator")
        auth.create_user("view11", "view-password-123", "viewer")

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
        return self.client("admin11", "admin-password-123")

    def inv(self):
        return self.client("inv11", "inv-password-123")

    def viewer(self):
        return self.client("view11", "view-password-123")

    def case(self, client, title="Υπόθεση 11"):
        r = client.post("/api/cases", json={"title": title})
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()


class NotesTest(Base):
    def test_notes_crud_tags_pin_search_permissions(self):
        c = self.inv()
        case = self.case(c)
        r = c.post(f"/api/cases/{case['id']}/notes", json={
            "title": "Πρώτη", "body": "**σημαντικό** <script>alert(1)</script>",
            "tags": [{"name": "απάτη", "color": "red"}, "follow-up"],
            "pinned": True, "entity_ref": "email:a@example.com"})
        self.assertEqual(r.status_code, 200, r.text)
        note = r.json()
        self.assertTrue(note["pinned"])
        self.assertEqual([t["name"] for t in note["tags"]],
                         ["απάτη", "follow-up"])
        # general note without case
        g = c.post("/api/notes", json={"body": "γενική σημείωση"})
        self.assertEqual(g.status_code, 200)
        self.assertIsNone(g.json()["case_id"])
        # search + pinned filter
        found = c.get("/api/notes", params={"q": "σημαντικό"}).json()
        self.assertEqual([n["id"] for n in found], [note["id"]])
        pinned = c.get("/api/notes", params={"pinned": "true"}).json()
        self.assertEqual([n["id"] for n in pinned], [note["id"]])
        # update by author, not by viewer/other investigator
        upd = c.put(f"/api/notes/{note['id']}", json={
            "title": "Πρώτη v2", "body": "ενημερωμένο", "tags": [],
            "pinned": False})
        self.assertEqual(upd.status_code, 200)
        self.assertEqual(upd.json()["title"], "Πρώτη v2")
        auth.create_user("inv11b", "inv-password-456", "investigator")
        other = self.client("inv11b", "inv-password-456")
        self.assertEqual(other.put(f"/api/notes/{note['id']}",
                                   json={"body": "x"}).status_code, 403)
        self.assertEqual(self.viewer().post(
            "/api/notes", json={"body": "x"}).status_code, 403)
        # admin may delete; audit recorded
        self.assertEqual(self.admin().delete(
            f"/api/notes/{note['id']}").status_code, 200)
        with db.connect() as conn:
            actions = [r[0] for r in conn.execute(
                "SELECT action FROM audit_log WHERE action LIKE 'note_%'")]
        self.assertIn("note_added", actions)
        self.assertIn("note_updated", actions)
        self.assertIn("note_deleted", actions)

    def test_note_xss_escaped_in_reports_and_frontend(self):
        c = self.inv()
        case = self.case(c)
        c.post(f"/api/cases/{case['id']}/notes", json={
            "title": "<img src=x onerror=alert(1)>",
            "body": "<script>alert(1)</script> τηλ 6971234567",
            "tags": [{"name": "6971234567", "color": "red"}]})
        detail = c.get(f"/api/cases/{case['id']}").json()
        html = reports.report_html(detail["case"], [], detail["notes"], [])
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertIn("&lt;script&gt;", html)
        dossier = reports.dossier_html(
            detail["case"], [], detail["notes"], [], [], redacted=True)
        self.assertNotIn("6971234567", dossier)
        js = (ROOT / "static" / "app.js").read_text(encoding="utf-8")
        self.assertIn("renderMarkdownLite", js)
        self.assertIn("esc(line)", js)


class TagsSavedPaletteTest(Base):
    def test_tags_filters_and_saved_searches(self):
        c = self.inv()
        case = self.case(c)
        r = c.put(f"/api/cases/{case['id']}/tags", json={"tags": [
            {"name": "προτεραιότητα-α", "color": "amber"}, "απάτη"]})
        self.assertEqual(r.status_code, 200, r.text)
        listed = c.get("/api/cases", params={"tag": "απάτη"}).json()
        self.assertEqual([x["id"] for x in listed], [case["id"]])
        self.assertTrue(listed[0]["tags"])
        self.assertEqual(c.get("/api/cases", params={
            "priority": "υψηλή"}).json(), [])
        inv = c.post("/api/investigate", json={
            "target": "GR1601101250000000012300695",
            "case_id": case["id"]}).json()
        c.put(f"/api/investigations/{inv['id']}/tags",
              json={"tags": [{"name": "απάτη", "color": "red"}]})
        filtered = c.get("/api/investigations",
                         params={"tag": "απάτη"}).json()
        self.assertEqual([i["id"] for i in filtered], [inv["id"]])
        self.assertEqual(filtered[0]["tags"][0]["name"], "απάτη")
        # saved searches are per user
        c.post("/api/saved-searches", json={
            "name": "Απάτες", "filters": {"tag": "απάτη", "pinned": True}})
        mine = c.get("/api/saved-searches").json()
        self.assertEqual(mine[0]["filters"]["tag"], "απάτη")
        self.assertEqual(self.viewer().get("/api/saved-searches").json(), [])
        c.delete(f"/api/saved-searches/{mine[0]['id']}")
        self.assertEqual(c.get("/api/saved-searches").json(), [])

    def test_palette_search_and_viewer_readonly(self):
        c = self.inv()
        case = self.case(c, "Υπόθεση Palette")
        c.post(f"/api/cases/{case['id']}/notes",
               json={"body": "σημείωση palette-στόχος"})
        data = c.get("/api/palette", params={"q": "Palette"}).json()
        kinds = {r["kind"] for r in data["results"]}
        self.assertIn("case", kinds)
        self.assertIn("note", kinds)
        recent = c.get("/api/palette").json()
        self.assertTrue(recent["results"])
        v = self.viewer().get("/api/palette", params={"q": "Palette"})
        self.assertEqual(v.status_code, 200)
        self.assertEqual(v.json()["role"], "viewer")
        anon = TestClient(main.app).get("/api/palette")
        self.assertEqual(anon.status_code, 401)


class DemoTest(Base):
    def test_demo_case_lifecycle_and_retention_exempt(self):
        # v2.21.0: DEMO is admin-only unless explicitly shared.
        self.assertEqual(self.inv().post("/api/cases/demo").status_code, 403)
        c = self.admin()
        demo = c.post("/api/cases/demo").json()
        self.assertTrue(demo["is_demo"])
        self.assertIn("DEMO", demo["title"])
        detail = c.get(f"/api/cases/{demo['id']}").json()
        self.assertGreaterEqual(len(detail["investigations"]), 4)
        targets = " ".join(i["target"] for i in detail["investigations"])
        self.assertIn("example.com", targets)
        self.assertIn("555", targets)
        self.assertTrue(all(i["result"].get("demo")
                            for i in detail["investigations"]))
        self.assertTrue(detail["notes"][0]["pinned"])
        # retention never classifies demo investigations
        for row in retention._rows():
            if row["case_id"] == demo["id"]:
                self.assertIsNone(retention.classify(
                    row, retention.get_settings(),
                    retention.datetime.now(retention.timezone.utc)))
        # normal case cannot be demo-deleted; demo can
        normal = self.case(c)
        self.assertEqual(c.delete(
            f"/api/cases/{normal['id']}/demo").status_code, 400)
        self.assertEqual(self.viewer().post(
            "/api/cases/demo").status_code, 403)
        self.assertEqual(c.delete(
            f"/api/cases/{demo['id']}/demo").status_code, 200)
        self.assertEqual(c.get(f"/api/cases/{demo['id']}").status_code, 404)


class FrontendGuideTest(Base):
    def test_frontend_assets_and_guide_parity(self):
        html = (ROOT / "static" / "index.html").read_text(encoding="utf-8")
        js = (ROOT / "static" / "app.js").read_text(encoding="utf-8")
        css = (ROOT / "static" / "styles.css").read_text(encoding="utf-8")
        for needle in ("palettepanel", "palettebtn", "tab-summary",
                       "tab-correlations", "tab-dossier", "democasebtn",
                       "saved_save", "notetitle"):
            self.assertIn(needle, html)
        for needle in ("openPalette", "activateCaseTab", "loadSummary",
                       "renderMarkdownLite", "createDemoCase",
                       "loadSavedSearches", "entityIcon"):
            self.assertIn(needle, js)
        self.assertIn(".palette-item", css)
        self.assertIn(".tagchip", css)
        el = guide.guide_view("el")
        en = guide.guide_view("en")
        self.assertEqual([s["id"] for s in el["sections"]],
                         [s["id"] for s in en["sections"]])
        self.assertIn("workspace", [s["id"] for s in el["sections"]])
        for a, b in zip(el["sections"], en["sections"]):
            self.assertEqual([x["type"] for x in a["blocks"]],
                             [x["type"] for x in b["blocks"]], a["id"])
        health = self.admin().get("/api/health").json()
        self.assertEqual(health["version"], "2.31.22")


if __name__ == "__main__":
    unittest.main()
