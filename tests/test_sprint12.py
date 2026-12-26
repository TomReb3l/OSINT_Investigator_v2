"""Sprint 12 v2.12.0: map, visual timeline, evidence gallery/compare."""
import io
import os
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="osint-test12-"))
os.environ.setdefault("AUTH_ENABLED", "true")
os.environ["MONITORING_SCHEDULER"] = "false"

from fastapi.testclient import TestClient  # noqa: E402
from PIL import Image  # noqa: E402

from app import auth, db, geo_timeline, guide, main, reports  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


class Base(unittest.TestCase):
    def setUp(self):
        self._old = os.environ.get("DATA_DIR")
        self.tmp = tempfile.mkdtemp(prefix="osint-sprint12-")
        os.environ["DATA_DIR"] = self.tmp
        db.init_db()
        main._rate.clear()
        auth.create_user("admin12", "admin-password-123", "admin")
        auth.create_user("inv12", "inv-password-123", "investigator")
        auth.create_user("view12", "view-password-123", "viewer")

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

    def inv(self):
        return self.client("inv12", "inv-password-123")

    def viewer(self):
        return self.client("view12", "view-password-123")

    def case(self, client):
        r = client.post("/api/cases", json={"title": "Υπόθεση 12"})
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()

    def store(self, case_id, type_, target, items):
        result = {"target": target, "type": type_, "summary": "s",
                  "sections": [{"title": "S", "items": items, "links": []}],
                  "caveats": [], "sources": [], "entities": [],
                  "lang": "el"}
        return main.store_investigation(result, case_id, "πιθανό", "inv12")


class MapTest(Base):
    def test_derived_points_exif_ip_place_no_guess(self):
        c = self.inv()
        case = self.case(c)
        self.store(case["id"], "image", "photo.jpg", [
            {"label": "GPS συντεταγμένες (EXIF)",
             "value": "37.983800, 23.727500"}])
        self.store(case["id"], "ip", "8.8.8.8", [
            {"label": "Συντεταγμένες (κατά προσέγγιση)",
             "value": "37.751, -97.822"},
            {"label": "Περιοχή / Πόλη", "value": "Kansas / Wichita"}])
        self.store(case["id"], "person", "Demo Person | Athens", [
            {"label": "Πόλη (φίλτρο ερευνητή)", "value": "Athens"}])
        data = c.get(f"/api/cases/{case['id']}/map").json()
        kinds = [p["kind"] for p in data["points"]]
        self.assertIn("exif", kinds)
        self.assertIn("ip_approx", kinds)
        ip = next(p for p in data["points"] if p["kind"] == "ip_approx")
        self.assertTrue(ip["approximate"])
        place = [p for p in data["points"] if p["kind"] == "place"]
        self.assertTrue(place)
        self.assertTrue(all(p["lat"] is None for p in place))
        self.assertIn("OpenStreetMap", data["tiles_note"])

    def test_manual_point_crud_validation_permissions(self):
        c, v = self.inv(), self.viewer()
        case = self.case(c)
        r = c.post(f"/api/cases/{case['id']}/map/points", json={
            "title": "Σημείο", "lat": 37.98, "lon": 23.72,
            "entity_ref": "person:demo"})
        self.assertEqual(r.status_code, 200, r.text)
        pid = r.json()["id"]
        bad = c.post(f"/api/cases/{case['id']}/map/points", json={
            "title": "x", "lat": 999, "lon": 0})
        self.assertEqual(bad.status_code, 400)
        denied = v.post(f"/api/cases/{case['id']}/map/points", json={
            "title": "x", "lat": 1, "lon": 1})
        self.assertEqual(denied.status_code, 403)
        # strict privacy: viewer reads only after explicit share
        self.assertEqual(
            v.get(f"/api/cases/{case['id']}/map").status_code, 403)
        r = c.post(f"/api/cases/{case['id']}/members",
                   json={"username": "view12", "role": "viewer"})
        self.assertEqual(r.status_code, 200, r.text)
        # shared viewer can read, still cannot write
        denied = v.post(f"/api/cases/{case['id']}/map/points", json={
            "title": "x", "lat": 1, "lon": 1})
        self.assertEqual(denied.status_code, 403)
        self.assertEqual(
            v.get(f"/api/cases/{case['id']}/map").status_code, 200)
        upd = c.put(f"/api/cases/{case['id']}/map/points/{pid}", json={
            "title": "Σημείο 2", "lat": 38.0, "lon": 23.7})
        self.assertEqual(upd.json()["title"], "Σημείο 2")
        self.assertEqual(
            c.delete(f"/api/cases/{case['id']}/map/points/{pid}")
            .status_code, 200)
        audit = c.get("/api/audit", params={"case_id": case["id"]}).json()
        actions = [a["action"] for a in audit]
        self.assertIn("map_point_created", actions)
        self.assertIn("map_point_deleted", actions)

    def test_geojson_csv_redaction(self):
        c = self.inv()
        case = self.case(c)
        c.post(f"/api/cases/{case['id']}/map/points", json={
            "title": "Ακριβές", "lat": 37.98381, "lon": 23.72754})
        gj = c.get(f"/api/cases/{case['id']}/map/export").json()
        self.assertEqual(gj["type"], "FeatureCollection")
        self.assertEqual(gj["features"][0]["geometry"]["coordinates"],
                         [23.72754, 37.98381])
        red = c.get(f"/api/cases/{case['id']}/map/export",
                    params={"redacted": "true"}).json()
        self.assertEqual(red["features"][0]["geometry"]["coordinates"],
                         [23.7, 38.0])
        csv_text = c.get(f"/api/cases/{case['id']}/map/export",
                         params={"format": "csv"}).text
        self.assertIn("Ακριβές", csv_text)
        # dossier redacted rounds coords
        points = geo_timeline.all_points(case["id"], [])
        html = reports.dossier_html(
            {"title": "T", "status": "ανοικτή", "created_by": "x",
             "created_at": "2026-01-01", "reference": "", "priority": "",
             "legal_basis": "", "description": "", "executive_summary": ""},
            [], [], [], [], redacted=True, map_points=points)
        self.assertIn("38.0", html)
        self.assertNotIn("37.98381", html)


class TimelineTest(Base):
    def test_manual_event_crud_and_aggregation(self):
        c, v = self.inv(), self.viewer()
        case = self.case(c)
        r = c.post(f"/api/cases/{case['id']}/timeline/events", json={
            "title": "Συνάντηση", "starts_at": "2026-12-19T14:30",
            "ends_at": "2026-12-19T15:30", "entity_ref": "person:demo"})
        self.assertEqual(r.status_code, 200, r.text)
        eid = r.json()["id"]
        bad = c.post(f"/api/cases/{case['id']}/timeline/events", json={
            "title": "x", "starts_at": "χθες"})
        self.assertEqual(bad.status_code, 400)
        denied = v.post(f"/api/cases/{case['id']}/timeline/events", json={
            "title": "x", "starts_at": "2026-12-19T10:00"})
        self.assertEqual(denied.status_code, 403)
        events = c.get(f"/api/cases/{case['id']}/timeline").json()
        kinds = [e["kind"] for e in events]
        self.assertIn("manual", kinds)
        self.assertIn("case", kinds)
        self.assertIn("audit", kinds)
        upd = c.put(f"/api/cases/{case['id']}/timeline/events/{eid}", json={
            "title": "Συνάντηση 2", "starts_at": "2026-12-20T09:00"})
        self.assertEqual(upd.json()["title"], "Συνάντηση 2")
        self.assertEqual(
            c.delete(f"/api/cases/{case['id']}/timeline/events/{eid}")
            .status_code, 200)


class GalleryCompareTest(Base):
    def _upload_image(self, c, case_id, color=(200, 30, 30)):
        buf = io.BytesIO()
        Image.new("RGB", (64, 48), color).save(buf, "JPEG")
        r = c.post("/api/image",
                   files={"file": ("photo.jpg", buf.getvalue(),
                                   "image/jpeg")},
                   data={"case_id": str(case_id), "lang": "el"})
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()

    def test_gallery_thumb_download_compare(self):
        c = self.inv()
        case = self.case(c)
        a = self._upload_image(c, case["id"], (200, 30, 30))
        b = self._upload_image(c, case["id"], (30, 30, 200))
        gallery = c.get(f"/api/cases/{case['id']}/gallery").json()
        self.assertEqual(gallery["count"], 2)
        item = gallery["items"][0]
        self.assertTrue(item["is_image"])
        self.assertTrue(item["thumb_url"])
        self.assertTrue(item["hashes"]["sha256"])
        thumb = c.get(item["thumb_url"])
        self.assertEqual(thumb.status_code, 200)
        self.assertEqual(thumb.headers["content-type"], "image/jpeg")
        dl = c.get(f"/api/investigations/{a['id']}/file")
        self.assertEqual(dl.status_code, 200)
        self.assertGreater(len(dl.content), 100)
        comp = c.post("/api/compare", json={
            "a_kind": "investigation", "a_id": a["id"],
            "b_kind": "investigation", "b_id": b["id"]}).json()
        self.assertIn("diff", comp)
        self.assertFalse(comp["same_hash"])
        self.assertTrue(comp["a"]["image_url"])
        audit = c.get("/api/audit", params={"case_id": case["id"]}).json()
        actions = [x["action"] for x in audit]
        self.assertIn("evidence_downloaded", actions)
        self.assertIn("evidence_compared", actions)

    def test_demo_map_timeline_gallery_and_frontend(self):
        # v2.21.0: DEMO is admin-only unless explicitly shared.
        c = self.client("admin12", "admin-password-123")
        demo = c.post("/api/cases/demo").json()
        points = c.get(f"/api/cases/{demo['id']}/map").json()["points"]
        self.assertTrue(any(p["kind"] == "manual" for p in points))
        events = c.get(f"/api/cases/{demo['id']}/timeline").json()
        self.assertTrue(any(e["kind"] == "manual" for e in events))
        gallery = c.get(f"/api/cases/{demo['id']}/gallery").json()
        self.assertEqual(gallery["count"], 0)
        # deleting demo cleans map/timeline rows
        self.assertEqual(
            c.delete(f"/api/cases/{demo['id']}/demo").status_code, 200)
        with db.connect() as conn:
            left = conn.execute(
                "SELECT (SELECT COUNT(*) FROM map_points WHERE case_id=?) + "
                "(SELECT COUNT(*) FROM timeline_events WHERE case_id=?)",
                (demo["id"], demo["id"])).fetchone()[0]
        self.assertEqual(left, 0)
        html = (ROOT / "static/index.html").read_text(encoding="utf-8")
        js = (ROOT / "static/app.js").read_text(encoding="utf-8")
        for marker in ('data-tab="map"', 'id="map_canvas"', 'id="tl_canvas"',
                       'id="gallerygrid"', 'id="lightbox"',
                       "tile.openstreetmap.org", "map_tiles_warn"):
            self.assertIn(marker, html + js)
        # tiles off by default: checkbox has no checked attribute
        self.assertNotIn('id="map_tiles" checked', html)

    def test_guide_parity_and_version(self):
        el = [(s["id"], [b[0] for b in s["el"]["blocks"]])
              for s in guide.SECTIONS]
        en = [(s["id"], [b[0] for b in s["en"]["blocks"]])
              for s in guide.SECTIONS]
        self.assertEqual(el, en)
        self.assertIn("map-timeline-gallery", [s[0] for s in el])
        self.assertEqual(guide.guide_view("en")["version"], "2.31.24")


if __name__ == "__main__":
    unittest.main()
