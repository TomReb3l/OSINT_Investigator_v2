"""FIX-07 regression tests: user directory (/api/users-lite) minimization.

Only accounts that may assign / add members / share (require_write) can read
the directory; it returns username + role only; administrators stay listed
because they are valid assignees; assignment authorization is unchanged."""
import json
import os
import pathlib
import re
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="osint-fix07-"))
os.environ.setdefault("AUTH_ENABLED", "true")
os.environ.setdefault("MONITORING_SCHEDULER", "false")

from fastapi.testclient import TestClient  # noqa: E402

from app import auth, db, main  # noqa: E402

JS = (pathlib.Path(__file__).resolve().parent.parent / "static/app.js"
      ).read_text(encoding="utf-8")
USERS = {"f7admin": "admin", "f7inv": "investigator", "f7inv2": "investigator",
         "f7view": "viewer", "f7demo": "demo"}
SECRET_WORDS = ("pass", "hash", "salt", "totp", "recovery", "token",
                "session", "email", "secret", "key", "login", "force")


class UserDirectory(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        env = mock.patch.dict(os.environ, {
            "DATA_DIR": tempfile.mkdtemp(prefix="osint-fix07-")})
        env.start()
        cls.addClassCleanup(env.stop)
        main._rate.clear()
        db.init_db()
        for name, role in USERS.items():
            auth.create_user(name, f"{name}-password-123", role)
        auth.create_user("f7gone", "f7gone-password-123", "investigator")
        with db.connect() as conn:
            conn.execute("UPDATE users SET active=0 WHERE username='f7gone'")
        cls.anonymous = TestClient(main.app)
        cls.anonymous.__enter__()
        cls.addClassCleanup(cls.anonymous.__exit__, None, None, None)
        cls.c = {}
        for name in USERS:
            client = TestClient(main.app)
            client.__enter__()
            cls.addClassCleanup(client.__exit__, None, None, None)
            assert client.post("/api/auth/login", json={
                "username": name, "password": f"{name}-password-123"}
            ).status_code == 200, name
            cls.c[name] = client

    # 1, 8
    def test_unauthenticated_is_rejected(self):
        self.assertEqual(self.anonymous.get("/api/users-lite").status_code, 401)

    # 2, 3
    def test_writers_get_username_and_role_only(self):
        for name in ("f7admin", "f7inv", "f7inv2"):
            r = self.c[name].get("/api/users-lite")
            self.assertEqual(r.status_code, 200, name)
            users = r.json()["users"]
            self.assertEqual(list(r.json()), ["users"])
            for u in users:
                self.assertEqual(set(u), {"username", "role"}, (name, u))
            by = {u["username"]: u["role"] for u in users}
            self.assertEqual(by["f7admin"], "admin")      # still assignable
            self.assertEqual(by["f7inv2"], "investigator")
            self.assertEqual(by["f7view"], "viewer")
            self.assertNotIn("f7gone", by)                 # inactive
            self.assertNotIn("f7demo", by)                 # ephemeral demo
            self.assertEqual([u["username"] for u in users],
                             sorted(u["username"] for u in users))

    # 4
    def test_viewer_and_demo_accounts_are_refused(self):
        for name in ("f7view", "f7demo"):
            r = self.c[name].get("/api/users-lite")
            self.assertEqual(r.status_code, 403, name)
            self.assertNotIn("users", r.json())

    # 7
    def test_no_sensitive_metadata_anywhere_in_response(self):
        text = self.c["f7inv"].get("/api/users-lite").text.lower()
        for word in SECRET_WORDS:
            self.assertNotIn(word, text, word)
        for pw in USERS:
            self.assertNotIn(f"{pw}-password", text)

    def test_user_ids_and_flags_are_not_exposed(self):
        for u in self.c["f7inv"].get("/api/users-lite").json()["users"]:
            self.assertNotIn("id", u)
            self.assertNotIn("is_demo", u)

    # 5, 6, 10
    def test_assignment_workflow_and_authorization_unchanged(self):
        inv = self.c["f7inv"]
        case = inv.post("/api/cases", json={"title": "fix07"}).json()
        cid = case["id"]
        listed = {u["username"] for u in inv.get("/api/users-lite").json()["users"]}
        for target in ("f7inv2", "f7admin"):
            self.assertIn(target, listed)
            r = inv.put(f"/api/cases/{cid}/assignee", json={"assignee": target})
            self.assertEqual(r.status_code, 200, (target, r.text))
            self.assertEqual(r.json()["assignee"], target)
        # server still validates the target, not the picker
        self.assertEqual(inv.put(f"/api/cases/{cid}/assignee",
                                 json={"assignee": "f7gone"}).status_code, 400)
        self.assertEqual(inv.put(f"/api/cases/{cid}/assignee",
                                 json={"assignee": "nobody"}).status_code, 400)
        # members
        r = inv.post(f"/api/cases/{cid}/members",
                     json={"username": "f7inv2", "role": "viewer"})
        self.assertEqual(r.status_code, 200, r.text)
        # unauthorized actors stay blocked, whatever the directory says
        other = self.c["f7inv2"].put(f"/api/cases/{cid}/assignee",
                                     json={"assignee": "f7inv"})
        self.assertEqual(other.status_code, 403)
        self.assertEqual(self.c["f7view"].put(
            f"/api/cases/{cid}/assignee", json={"assignee": "f7inv"}
        ).status_code, 403)
        self.assertEqual(self.c["f7demo"].put(
            f"/api/cases/{cid}/assignee", json={"assignee": "f7inv"}
        ).status_code, 403)
        self.assertEqual(self.c["f7view"].post(
            f"/api/cases/{cid}/members",
            json={"username": "f7inv", "role": "viewer"}).status_code, 403)

    def test_full_user_list_stays_admin_only(self):
        self.assertEqual(self.c["f7admin"].get("/api/users").status_code, 200)
        for name in ("f7inv", "f7view", "f7demo"):
            self.assertEqual(self.c[name].get("/api/users").status_code, 403)
        self.assertEqual(self.anonymous.get("/api/users").status_code, 401)


HARNESS = r"""
(async () => {
  const esc = (s) => String(s ?? '').replace(/&/g,'&amp;').replace(/</g,'&lt;');
  const t = (k) => k; const roleLabel = (r) => r;
  let me = null, usersLiteCache = [], calls = 0;
  const api = async () => { calls++; return {users: [{username: 'a', role: 'admin'},
                                                  {username: 'b', role: 'investigator'}]}; };
  %(fns)s
  const out = {};
  for (const [name, role, demo] of [['inv','investigator',false],['admin','admin',false],
                                    ['viewer','viewer',false],['demo','investigator',true]]) {
    me = {user: {role, is_demo: demo}}; calls = 0; usersLiteCache = [];
    await loadUsersLite();
    out[name] = {calls, n: usersLiteCache.length,
      sel: userOptions('b', true), ro: userOptions('zed', false)};
  }
  console.log(JSON.stringify(out));
})();
"""


@unittest.skipUnless(shutil.which("node"), "node not available")
class FrontEndPickers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        def fn(name):
            m = re.search(rf"^(async )?function {name}\(.*?^\}}", JS, re.S | re.M)
            return m.group(0)
        canwrite = re.search(r"^const canWrite = .*$", JS, re.M).group(0)
        script = HARNESS % {"fns": "\n".join(
            [canwrite, fn("isDemoUser"), fn("loadUsersLite"),
             fn("userOptions")])}
        done = subprocess.run(["node"], input=script, capture_output=True,
                              text=True, encoding="utf-8", check=True,
                              timeout=60)
        cls.out = json.loads(done.stdout)

    # 9
    def test_writers_load_directory_and_select_works(self):
        for name in ("inv", "admin"):
            o = self.out[name]
            self.assertEqual((o["calls"], o["n"]), (1, 2))
            self.assertIn('value="b" selected', o["sel"])
            self.assertIn('value="a"', o["sel"])

    def test_read_only_accounts_do_not_request_it_and_keep_current_value(self):
        for name in ("viewer", "demo"):
            o = self.out[name]
            self.assertEqual((o["calls"], o["n"]), (0, 0), name)
            self.assertIn('value="b" selected', o["sel"])  # assignee visible
        self.assertIn('value="zed" selected', self.out["inv"]["ro"])


if __name__ == "__main__":
    unittest.main()
