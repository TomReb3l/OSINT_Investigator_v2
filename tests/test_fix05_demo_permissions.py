"""FIX-05 regression tests: DEMO training-case permissions and feedback.

Server side (authoritative): only an administrator that is not a shared DEMO
account may create/delete the DEMO case. Front end: the controls follow the
same rule and a refusal produces localized feedback. The real app.js
functions are run under Node with a stub DOM; the permission predicate is
checked against the real /api/me payload and the real endpoint status."""
import json
import os
import pathlib
import re
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="osint-fix05-"))
os.environ.setdefault("AUTH_ENABLED", "true")
os.environ.setdefault("MONITORING_SCHEDULER", "false")

from fastapi.testclient import TestClient  # noqa: E402

from app import auth, db, main  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent
JS = (ROOT / "static/app.js").read_text(encoding="utf-8")
HTML = (ROOT / "static/index.html").read_text(encoding="utf-8")
GREEK = re.compile(r"[\u0370-\u03ff]")
USERS = {"f5admin": "admin", "f5inv": "investigator", "f5view": "viewer",
         "f5demo": "demo"}


def _fn(name: str) -> str:
    match = re.search(rf"^(async )?function {name}\(.*?^\}}", JS, re.S | re.M)
    assert match, name
    return match.group(0)


class _Fixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        env = mock.patch.dict(os.environ, {
            "DATA_DIR": tempfile.mkdtemp(prefix="osint-fix05-")})
        env.start()
        cls.addClassCleanup(env.stop)
        main._rate.clear()
        db.init_db()
        for name, role in USERS.items():
            auth.create_user(name, f"{name}-password-123", role)
        cls.clients = {}
        for name in USERS:
            client = TestClient(main.app)
            client.__enter__()
            cls.addClassCleanup(client.__exit__, None, None, None)
            assert client.post("/api/auth/login", json={
                "username": name, "password": f"{name}-password-123"}
            ).status_code == 200, name
            cls.clients[name] = client

    def demo_cases(self):
        with db.connect() as conn:
            return conn.execute(
                "SELECT COUNT(*) FROM cases WHERE is_demo=1").fetchone()[0]


class DemoCaseServerAuthorization(_Fixture):
    def test_administrator_can_create_and_delete_a_demo_case(self):
        admin = self.clients["f5admin"]
        before = self.demo_cases()
        r = admin.post("/api/cases/demo")
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(self.demo_cases(), before + 1)
        cid = r.json()["id"]
        self.assertEqual(admin.delete(f"/api/cases/{cid}/demo").status_code, 200)
        self.assertEqual(self.demo_cases(), before)

    def test_investigator_viewer_and_demo_account_are_refused(self):
        for name in ("f5inv", "f5view", "f5demo"):
            before = self.demo_cases()
            r = self.clients[name].post("/api/cases/demo")
            self.assertEqual(r.status_code, 403, (name, r.text))
            self.assertEqual(self.demo_cases(), before, name)

    def test_unauthenticated_request_is_rejected(self):
        with TestClient(main.app) as anonymous:
            self.assertEqual(anonymous.post("/api/cases/demo").status_code, 401)

    def test_non_admin_cannot_delete_a_demo_case(self):
        cid = self.clients["f5admin"].post("/api/cases/demo").json()["id"]
        for name in ("f5inv", "f5view", "f5demo"):
            r = self.clients[name].delete(f"/api/cases/{cid}/demo")
            self.assertEqual(r.status_code, 403, name)
        self.assertEqual(
            self.clients["f5admin"].delete(f"/api/cases/{cid}/demo").status_code,
            200)

    def test_refusal_message_is_localized(self):
        inv = self.clients["f5inv"]
        en = inv.post("/api/cases/demo", headers={"X-Lang": "en"}).json()["detail"]
        el = inv.post("/api/cases/demo", headers={"X-Lang": "el"}).json()["detail"]
        self.assertEqual(en, "Administrator role required.")
        self.assertEqual(el, "Απαιτείται ρόλος διαχειριστή.")

    def test_regular_case_creation_is_unaffected(self):
        for name, status in (("f5admin", 200), ("f5inv", 200), ("f5view", 403)):
            r = self.clients[name].post("/api/cases", json={"title": f"c-{name}"})
            self.assertEqual(r.status_code, status, (name, r.text))


HARNESS = r"""
const I = eval('(' + %(i18n)s + ')');
const out = {};
for (const lang of ['el', 'en']) {
  const t = (k) => I[lang][k] ?? I.el[k] ?? k;
  const esc = (s) => String(s ?? '').replace(/&/g,'&amp;').replace(/</g,'&lt;');
  let me = null, activeCaseId = null;
  const toasts = [], calls = [];
  const showToast = (m) => toasts.push(m);
  const els = {};
  const $ = (id) => els[id];
  const mkBtn = () => { const cls = new Set();
    return {disabled: false, classList: {toggle(c, on) { on ? cls.add(c) : cls.delete(c); },
            contains: (c) => cls.has(c)}}; };
  let apiImpl = async () => ({id: 7});
  const api = async (...a) => { calls.push(a); return apiImpl(...a); };
  const refreshCaseViews = async () => {}; const activateCaseTab = () => {};
  %(fns)s
  const roles = %(roles)s;
  const res = {};
  for (const [name, payload] of Object.entries(roles)) {
    me = payload; els.democasebtn = mkBtn(); applyDemoCaseAvailability();
    const ids = paletteActions().map((a) => a.id);
    els.summarybox = {innerHTML: ''}; els.collabbox = {innerHTML: ''}; els.guidancebox = {innerHTML: ''};
    activeCaseId = null; await loadSummary();
    res[name] = {can: canManageDemoCase(), hidden: els.democasebtn.classList.contains('hidden'),
                 disabled: els.democasebtn.disabled, palette: ids.includes('demo'),
                 summaryBtn: els.summarybox.innerHTML.includes('id="summary-demo"')};
  }
  // handler behaviour
  me = roles.f5inv; calls.length = 0; toasts.length = 0; await createDemoCase();
  res.inv_click = {apiCalls: calls.length, toast: toasts.slice()};
  me = roles.f5admin; calls.length = 0; toasts.length = 0;
  apiImpl = async () => { const e = new Error('Administrator role required.'); e.status = 403; throw e; };
  await createDemoCase();
  res.admin_403 = {apiCalls: calls.length, toast: toasts.slice()};
  apiImpl = async () => { const e = new Error('boom'); e.status = 500; throw e; };
  toasts.length = 0; await createDemoCase(); res.admin_500 = toasts.slice();
  apiImpl = async () => ({id: 42}); toasts.length = 0; calls.length = 0;
  await createDemoCase(); res.admin_ok = {id: activeCaseId, toasts: toasts.length, path: calls[0][0]};
  out[lang] = res;
}
console.log(JSON.stringify(out));
"""


def _run(roles):
    i18n = re.search(r"const I18N = (\{[\s\S]*?\n\});", JS).group(1)
    fns = "\n".join(_fn(n) for n in (
        "canManageDemoCase", "applyDemoCaseAvailability", "demoCaseError",
        "createDemoCase", "paletteActions", "loadSummary"))
    script = "(async () => {" + HARNESS % {
        "i18n": json.dumps(i18n), "fns": fns, "roles": json.dumps(roles)} + "})();"
    done = subprocess.run(["node"], input=script, capture_output=True,
                          text=True, encoding="utf-8", check=True,
                          timeout=60)
    return json.loads(done.stdout)


@unittest.skipUnless(shutil.which("node"), "node not available")
class DemoCaseUiFollowsPolicy(_Fixture):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.me = {n: c.get("/api/me").json() for n, c in cls.clients.items()}
        cls.status = {n: c.post("/api/cases/demo").status_code
                      for n, c in cls.clients.items()}
        cls.ui = _run(cls.me)

    def test_ui_permission_matches_backend_for_every_role(self):
        for name in USERS:
            allowed = self.status[name] == 200
            for lang in ("el", "en"):
                ui = self.ui[lang][name]
                self.assertEqual(ui["can"], allowed, (name, lang))
                self.assertEqual(ui["hidden"], not allowed, (name, lang))
                self.assertEqual(ui["disabled"], not allowed, (name, lang))
                self.assertEqual(ui["palette"], allowed, (name, lang))
                self.assertEqual(ui["summaryBtn"], allowed, (name, lang))

    def test_open_mode_local_user_matches_backend(self):
        with mock.patch.object(auth, "auth_enabled", lambda: False):
            with TestClient(main.app) as open_client:
                me = open_client.get("/api/me").json()
                status = open_client.post("/api/cases/demo").status_code
        ui = _run({"f5inv": me, "f5admin": me})["en"]["f5admin"]
        self.assertEqual(status, 200)
        self.assertTrue(ui["can"])

    def test_unauthorized_click_never_calls_the_api_and_explains_why(self):
        for lang, word in (("en", "administrator"), ("el", "διαχειριστή")):
            click = self.ui[lang]["inv_click"]
            self.assertEqual(click["apiCalls"], 0)
            self.assertEqual(len(click["toast"]), 1)
            self.assertIn(word, click["toast"][0])

    def test_http_403_produces_localized_feedback_with_server_reason(self):
        en = self.ui["en"]["admin_403"]["toast"][0]
        el = self.ui["el"]["admin_403"]["toast"][0]
        self.assertIn("requires the administrator role", en)
        self.assertIn("Administrator role required.", en)
        self.assertIsNone(GREEK.search(en))
        self.assertIn("απαιτεί ρόλο διαχειριστή", el)

    def test_other_errors_are_reported_and_success_is_silent(self):
        self.assertIn("could not be completed", self.ui["en"]["admin_500"][0])
        ok = self.ui["en"]["admin_ok"]
        self.assertEqual(ok, {"id": 42, "toasts": 0,
                              "path": "/api/cases/demo"})


class DemoCaseStaticChecks(unittest.TestCase):
    def test_new_keys_in_both_languages(self):
        for key in ("demo_case_admin_only", "demo_case_failed"):
            self.assertEqual(JS.count(f"    {key}:"), 2, key)

    def test_button_is_a_real_accessible_button_and_not_hardcoded_hidden(self):
        match = re.search(r'<button id="democasebtn"[^>]*>', HTML)
        self.assertIsNotNone(match)
        self.assertIn('data-i18n="demo_btn"', match.group(0))
        self.assertNotIn("hidden", match.group(0))  # visibility is role-driven

    def test_server_stays_the_authority(self):
        import inspect
        src = inspect.getsource(main.create_demo) + inspect.getsource(main.delete_demo)
        self.assertEqual(src.count("require_admin(request)"), 2)


if __name__ == "__main__":
    unittest.main()
