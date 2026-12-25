"""v2.31.14 full DEMO fixes."""
import asyncio
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="osint-test314-"))
os.environ["MONITORING_SCHEDULER"] = "false"

from fastapi.testclient import TestClient  # noqa: E402

from app import (api_usage, auth, capability, darkweb, db, guide,
                 keyed_sources, lookups, main, modules)  # noqa: E402
from app.paths import VERSION  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
JS = (ROOT / "static" / "app.js").read_text(encoding="utf-8")
HTML = (ROOT / "static" / "index.html").read_text(encoding="utf-8")


class Sprint314(unittest.TestCase):
    def setUp(self):
        self._old = os.environ.get("DATA_DIR")
        os.environ["DATA_DIR"] = tempfile.mkdtemp(prefix="osint-s314-")
        db.init_db(); main._rate.clear()
        auth.create_user("admin314", "admin-password-123", "admin")
        auth.create_user("inv314", "inv-password-123", "investigator")
        auth.create_user("demo314", "demo-password-123", "investigator",
                         is_demo=True)

    def tearDown(self):
        if self._old is None: os.environ.pop("DATA_DIR", None)
        else: os.environ["DATA_DIR"] = self._old

    def client(self, u, p):
        c = TestClient(main.app)
        r = c.post("/api/auth/login", json={"username": u, "password": p})
        self.assertEqual(r.status_code, 200, r.text); return c

    def test_version_visible_header_footer_guide(self):
        self.assertEqual(VERSION, "2.31.14")
        self.assertIn('id="appversion"', HTML)
        self.assertIn('id="footerversion"', HTML)
        self.assertIn("v2.31.14", HTML)
        self.assertIn('$("appversion").textContent = "v" + me.version', JS)
        for lang in ("el", "en"):
            view = guide.guide_view(lang)
            self.assertEqual(view["version"], "2.31.14")
            self.assertIn("v2.31.14", str(view))

    def test_demo_api_locked_actions_403_normal_ok(self):
        demo = self.client("demo314", "demo-password-123")
        for method, path, body in [
            ("post", "/api/auth/totp/enroll", {"password": "demo-password-123"}),
            ("post", "/api/auth/totp/confirm", {"code": "123456"}),
            ("post", "/api/auth/sessions/revoke-others", None),
            ("post", "/api/cases", {"title": "quick case"}),
            ("get", "/api/cases/1/export/stix", None),
            ("get", "/api/cases/1/export/csv", None),
            ("get", "/api/cases/1/report?format=html", None),
            ("get", "/api/cases/1/export.zip", None),
            ("get", "/api/cases/1/map/export", None),
        ]:
            r = getattr(demo, method)(path, json=body) if body else getattr(demo, method)(path)
            self.assertEqual(r.status_code, 403, (path, r.text))
        r_en = demo.post("/api/auth/sessions/revoke-others?lang=en")
        self.assertIn("shared test account", r_en.json()["detail"])
        inv = self.client("inv314", "inv-password-123")
        case = inv.post("/api/cases", json={"title": "normal case"})
        self.assertEqual(case.status_code, 200, case.text)
        cid = case.json()["id"]
        self.assertEqual(inv.get(f"/api/cases/{cid}/export/stix").status_code, 200)
        self.assertEqual(inv.post("/api/auth/sessions/revoke-others").status_code, 200)

    def test_demo_ui_restrictions_and_copy(self):
        self.assertIn("applyDemoRestrictions", JS)
        for token in ['"quickcasebtn"', '"exportzip"', "demo_recent_empty", "demo_activity_empty",
                      "demo_no_case", "loadRecent() {\n  const box",
                      "if (isDemoUser()) {"]:
            self.assertIn(token, JS)
        # demo banner is the copy shown instead of saved/Recent promises
        self.assertIn('sn.textContent = t("demo_social_note")', JS)
        self.assertIn('dn.textContent = t("demo_darkweb_note")', JS)

    def test_darkweb_standalone_mentions_only(self):
        parsed = {"total": 0, "stealers": []}
        with patch.object(darkweb, "hudsonrock_lookup",
                          new=AsyncMock(return_value=parsed)):
            result = asyncio.run(lookups.investigate(
                "demo@example.com", "darkweb", lang="el"))
        self.assertEqual(result["type"], "darkweb")
        self.assertEqual(result["selector_type"], "email")
        kinds = [s.get("kind") for s in result["sections"]]
        self.assertIn("darkweb", kinds)
        titles = " ".join(s.get("title", "") for s in result["sections"])
        self.assertNotIn("DNS", titles)
        dw = [s for s in result["sections"] if s.get("kind") == "darkweb"][0]
        self.assertTrue(dw["ready_queries"])
        self.assertTrue(dw["links"])
        self.assertIn("demo@example.com", HTML)  # DEMO button
        self.assertIn('id="darkweb_demo"', HTML)
        self.assertIn('{ id: "darkweb", type: "darkweb", example: "demo@example.com" }', JS)
        self.assertIn('explicitType = "darkweb"', JS)
        self.assertIn('darkweb: t("type_darkweb")', JS)

    def test_darkweb_hudson_unknown_clear(self):
        with patch.object(darkweb, "hudsonrock_lookup",
                          new=AsyncMock(side_effect=RuntimeError("down"))):
            result = asyncio.run(lookups.investigate(
                "demo@example.com", "darkweb", lang="el"))
        dw = [s for s in result["sections"] if s.get("kind") == "darkweb"][0]
        hud = [i for i in dw["items"] if "Hudson Rock" in i["label"]]
        self.assertTrue(hud)
        self.assertEqual(hud[0]["status"], "unknown")
        self.assertIn("Όχι «δεν βρέθηκε»", hud[0]["value"])

    def test_social_progress_and_restore(self):
        self.assertIn('btn.textContent = t("social_progress")', JS)
        self.assertIn("function restoreRunButtons()", JS)
        self.assertIn('sb.textContent = t("social_run")', JS)
        self.assertIn('$(resultBoxId || "result").innerHTML', JS)

    def test_zerion_zero_no_call_unknown(self):
        with patch.object(keyed_sources.modules, "api_key", return_value="k"), \
             patch.object(keyed_sources, "_request",
                          new=AsyncMock(side_effect=AssertionError("called"))):
            items = asyncio.run(keyed_sources.zerion_wallet_items(
                keyed_sources.ZERO_ADDRESS))
        self.assertEqual(items[0]["status"], "unknown")
        self.assertIn("μη εφαρμόσιμο", items[0]["value"])
        self.assertIn("δεν έγινε κλήση", items[0]["value"])

    def test_ipqs_credits_unknown(self):
        for msg in ("Insufficient credits", "Out of credits",
                    "Quota limit exceeded"):
            items = keyed_sources.parse_ipqs_phone(
                {"success": False, "message": msg})
            self.assertEqual(items[0]["status"], "unknown", msg)
            self.assertIn("credits", items[0]["value"])

    def test_reverse_photo_guided_demo_ephemeral(self):
        import io
        from PIL import Image
        buf = io.BytesIO(); Image.new("RGB", (8, 8), "red").save(buf, "PNG")
        demo = self.client("demo314", "demo-password-123")
        r = demo.post("/api/image", files={
            "file": ("demo.png", buf.getvalue(), "image/png")},
            data={"lang": "el"})
        self.assertEqual(r.status_code, 200, r.text)
        inv = r.json()
        self.assertTrue(inv["ephemeral"])
        rp = inv["result"]["reverse_photo"]
        self.assertEqual([e["name"] for e in rp["engines"]],
                         ["Google Lens", "Yandex Images", "TinEye",
                          "Bing Visual Search"])
        self.assertIn("Καμία αναγνώριση προσώπου", rp["caveat"])
        self.assertTrue(rp["demo_ephemeral"])
        uploads = list((Path(os.environ["DATA_DIR"]) / "uploads").glob("*"))             if (Path(os.environ["DATA_DIR"]) / "uploads").exists() else []
        self.assertEqual(uploads, [])
        for token in ["reverse-photo-panel", "rphoto_crop_download",
                      "rphoto_candidates", "data-rphoto-user",
                      "createImageBitmap", "candidate_username"]:
            self.assertIn(token, JS + HTML)

    def test_reverse_photo_candidate_recorded_possible(self):
        import io
        from PIL import Image
        buf = io.BytesIO(); Image.new("RGB", (8, 8), "blue").save(buf, "PNG")
        inv_c = self.client("inv314", "inv-password-123")
        r = inv_c.post("/api/image", files={
            "file": ("x.png", buf.getvalue(), "image/png")}, data={"lang": "el"})
        self.assertEqual(r.status_code, 200, r.text)
        inv_id = r.json()["id"]
        r2 = inv_c.post(f"/api/investigations/{inv_id}/manual-checks", json={
            "source": "Google Lens", "candidate_username": "possible-user",
            "candidate_url": "https://example.com/possible-user",
            "candidate_confidence": "possible", "note": "same background"})
        self.assertEqual(r2.status_code, 200, r2.text)
        checks = r2.json()["manual_checks"]
        self.assertEqual(checks[-1]["candidate_username"], "possible-user")
        self.assertEqual(checks[-1]["candidate_confidence"], "possible")

    def test_personal_api_keys_priority_quota_admin_demo(self):
        admin = self.client("admin314", "admin-password-123")
        inv = self.client("inv314", "inv-password-123")
        demo = self.client("demo314", "demo-password-123")
        central = "central-secret-1111"; personal = "personal-secret-2222"
        self.assertEqual(admin.put("/api/settings/api-keys/virustotal",
                                   json={"key": central}).status_code, 200)
        r = inv.put("/api/my-api-keys/virustotal", json={"key": personal})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertNotIn(personal, r.text)
        self.assertEqual(r.json()["masked"], "…2222")
        # encrypted at rest, priority personal -> central
        with db.connect() as conn:
            row = conn.execute("SELECT ciphertext FROM user_api_keys "
                               "WHERE username='inv314'").fetchone()
        self.assertNotIn(personal, row["ciphertext"])
        keys, sources = modules.resolved_keys("inv314")
        self.assertEqual(keys["virustotal"], personal)
        self.assertEqual(sources["virustotal"], "personal")
        keys2, sources2 = modules.resolved_keys("someone-else")
        self.assertEqual((keys2["virustotal"], sources2["virustotal"]),
                         (central, "central"))
        ctx = modules.begin_scan("full", "domain", username="inv314")
        self.assertEqual(modules.api_key("virustotal"), personal)
        # quota separate per user/source; central untouched
        api_usage.record("virustotal", 200)
        api_usage.record("virustotal", 200, owner="")
        self.assertEqual(api_usage.status("virustotal", owner="inv314")["calls_today"], 1)
        self.assertEqual(api_usage.status("virustotal")["calls_today"], 1)
        # own overview effective personal; admin sees status/usage, no value/masked
        own = inv.get("/api/my-api-keys").json()
        vt = next(x for x in own["providers"] if x["id"] == "virustotal")
        self.assertEqual(vt["effective_source"], "personal")
        self.assertTrue(vt["central_configured"])
        adm = admin.get("/api/settings/api-keys")
        self.assertNotIn(personal, adm.text); self.assertNotIn("2222", adm.text)
        avt = next(x for x in adm.json()["providers"] if x["id"] == "virustotal")
        self.assertEqual(avt["personal_users"][0]["username"], "inv314")
        self.assertEqual(avt["personal_users"][0]["usage"]["calls_today"], 1)
        # test endpoint saves accepted typed personal key, audit no secret
        with patch.object(main.keyed_sources, "test_provider_key",
                          new=AsyncMock(return_value={
                              "ok": True, "status": "valid",
                              "message": "ok"})) as tp:
            r = inv.post("/api/my-api-keys/shodan/test",
                         json={"key": "personal-shodan-3333"})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertTrue(r.json()["saved"])
        self.assertEqual(tp.call_args.kwargs.get("owner"), "inv314")
        with db.connect() as conn:
            audits = " ".join(str(tuple(r)) for r in conn.execute(
                "SELECT action,details FROM audit_log").fetchall())
        self.assertNotIn(personal, audits)
        self.assertNotIn("personal-shodan-3333", audits)
        self.assertIn("personal_api_key_set", audits)
        # demo cannot store/read/test/delete
        for method, path, body in [
                ("get", "/api/my-api-keys", None),
                ("put", "/api/my-api-keys/virustotal", {"key": personal}),
                ("post", "/api/my-api-keys/virustotal/test", {"key": personal}),
                ("delete", "/api/my-api-keys/virustotal", None)]:
            rr = getattr(demo, method)(path, json=body) if body else getattr(demo, method)(path)
            self.assertEqual(rr.status_code, 403, (path, rr.text))
        # delete falls back to central
        self.assertEqual(inv.delete("/api/my-api-keys/virustotal").status_code, 200)
        keys3, sources3 = modules.resolved_keys("inv314")
        self.assertEqual((keys3["virustotal"], sources3["virustotal"]),
                         (central, "central"))
        for token in ["myapikeybox", "/api/my-api-keys", "my_apikeys_title",
                      "apikey_effective"]:
            self.assertIn(token, JS + HTML)
        self.assertIn("προσωπικό σου, μετά το κεντρικό",
                      str(guide.guide_view("el")))


if __name__ == "__main__":
    unittest.main()
