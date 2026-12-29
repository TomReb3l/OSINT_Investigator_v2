"""FIX-04 regression tests: the evidence gallery empty-state.

The real renderGallery()/loadGallery() functions are extracted from
static/app.js and executed under Node with a minimal stub DOM (no browser,
no network), so the user-visible text is checked in both languages."""
import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="osint-fix04-"))
os.environ.setdefault("AUTH_ENABLED", "true")
os.environ.setdefault("MONITORING_SCHEDULER", "false")

from fastapi.testclient import TestClient  # noqa: E402

from app import auth, db, main  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent
JS = (ROOT / "static/app.js").read_text(encoding="utf-8")


def _function_source(name: str) -> str:
    match = re.search(rf"^(async )?function {name}\(.*?^\}}", JS,
                      re.S | re.M)
    assert match, name
    return match.group(0)


HARNESS = r"""
const I18N_SRC = %(i18n)s;
const I = eval('(' + I18N_SRC + ')');
const results = {};
for (const lang of ['el', 'en']) {
  const t = (k) => I[lang][k] ?? I.el[k] ?? k;
  const esc = (s) => String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;');
  const grid = {innerHTML: '', querySelectorAll: () => []};
  const filter = {value: ''};
  const el = {gallerygrid: grid, gallery_filter: filter,
              compare_a: {innerHTML: ''}, compare_b: {innerHTML: '', selectedIndex: 0}};
  const $ = (id) => el[id];
  const galleryCard = (i) => `<card>${i.title}</card>`;
  let activeCaseId = null, galleryCache = [], galleryState = "nocase", galleryRequestSeq = 0;
  let apiImpl = async () => ({items: []});
  const api = (...a) => apiImpl(...a);
  %(fns)s
  const run = async (name, setup) => {
    await setup();
    results[lang + ':' + name] = grid.innerHTML;
  };
  const web = {kind: 'web_evidence', id: 1, title: 'page', is_image: false};
  await run('nocase', async () => { activeCaseId = null; await loadGallery(); });
  await run('empty', async () => { activeCaseId = 1; apiImpl = async () => ({items: []}); await loadGallery(); });
  await run('filter', async () => { apiImpl = async () => ({items: [web]}); await loadGallery();
                                    filter.value = 'files'; renderGallery(); });
  await run('items', async () => { filter.value = ''; renderGallery(); });
  await run('error', async () => { apiImpl = async () => { throw new Error('boom'); }; await loadGallery(); });
  results[lang + ':cache-after-error'] = galleryCache.length;
}
console.log(JSON.stringify(results));
"""


def run_harness():
    i18n = re.search(r"const I18N = (\{[\s\S]*?\n\});", JS).group(1)
    fns = "\n".join(_function_source(n) for n in (
        "galleryEmptyKey", "galleryEmptyState", "renderGallery",
        "loadGallery"))
    script = "(async () => {" + HARNESS % {
        "i18n": json.dumps(i18n), "fns": fns} + "})();"
    out = subprocess.run(["node"], input=script, capture_output=True,
                         text=True, encoding="utf-8", check=True,
                         timeout=60).stdout
    return json.loads(out)


@unittest.skipUnless(shutil.which("node"), "node not available")
class GalleryEmptyStateRendering(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = run_harness()

    def text(self, lang, name):
        return re.sub(r"<[^>]+>", "", self.r[f"{lang}:{name}"]).strip()

    def test_no_case_selected_asks_for_a_case(self):
        self.assertIn("Select a case", self.text("en", "nocase"))
        self.assertIn("Επίλεξε υπόθεση", self.text("el", "nocase"))
        self.assertNotIn("No evidence", self.text("en", "nocase"))

    def test_empty_case_message_is_specific(self):
        self.assertIn("No web captures, images or files",
                      self.text("en", "empty"))
        self.assertIn("καταγραφές web", self.text("el", "empty"))

    def test_filter_that_hides_existing_items_is_not_reported_as_empty(self):
        self.assertIn("matches this filter", self.text("en", "filter"))
        self.assertIn("φίλτρο", self.text("el", "filter"))
        self.assertNotIn("No web captures", self.text("en", "filter"))

    def test_items_render_without_empty_state(self):
        self.assertIn("<card>page</card>", self.r["en:items"])
        self.assertNotIn("empty-state", self.r["en:items"])

    def test_load_failure_is_reported_and_stale_items_are_dropped(self):
        self.assertIn("could not be loaded", self.text("en", "error"))
        self.assertIn("Δεν ήταν δυνατή", self.text("el", "error"))
        self.assertEqual(self.r["en:cache-after-error"], 0)
        self.assertNotIn("<card>", self.r["en:error"])

    def test_each_state_is_in_one_language_and_accessible(self):
        greek = re.compile(r"[\u0370-\u03ff]")
        for name in ("nocase", "empty", "filter", "error"):
            self.assertIsNone(greek.search(self.text("en", name)), name)
            self.assertIsNotNone(greek.search(self.text("el", name)), name)
            html = self.r[f"en:{name}"]
            self.assertIn('role="status"', html)
            self.assertIn('aria-hidden="true"', html)  # decorative emoji


class GalleryStaticAndApi(unittest.TestCase):
    def test_new_keys_exist_in_both_languages(self):
        for key in ("gallery_none", "gallery_select_case",
                    "gallery_no_match", "gallery_load_failed"):
            self.assertEqual(JS.count(f"    {key}:"), 2, key)

    def test_gallery_endpoint_contract_unchanged(self):
        env = mock.patch.dict(os.environ, {"DATA_DIR": tempfile.mkdtemp(prefix="osint-fix04b-")})
        env.start()
        self.addCleanup(env.stop)
        main._rate.clear()
        db.init_db()
        try:
            auth.create_user("fix04admin", "fix04-admin-password", "admin")
        except Exception:
            pass
        with TestClient(main.app) as client:
            client.post("/api/auth/login", json={
                "username": "fix04admin", "password": "fix04-admin-password"})
            case = client.post("/api/cases", json={"title": "Empty"}).json()
            data = client.get(f"/api/cases/{case['id']}/gallery").json()
            self.assertEqual(data, {"case_id": case["id"], "items": [],
                                    "count": 0})
            self.assertEqual(client.get("/api/cases/99999/gallery").status_code,
                             404)


# --------------------------------------------------------------------------
# D4 verification: real API data -> real app.js flow, refresh, races, access
# --------------------------------------------------------------------------
FLOW_HARNESS = r"""
const I = eval('(' + %(i18n)s + ')');
const lang = 'en';
const t = (k) => I.en[k] ?? k;
const esc = (s) => String(s ?? '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/"/g,'&quot;');
const safeHref = (u) => u;
const bindEvidenceActions = () => {}; const bindGalleryControls = () => {};
const mk = () => ({innerHTML: '', value: '', selectedIndex: 0, querySelectorAll: () => []});
const el = {gallerygrid: mk(), gallery_filter: mk(), compare_a: mk(), compare_b: mk(), evidencelist: mk()};
const $ = (id) => el[id];
let activeCaseId = null, galleryCache = [], galleryState = 'nocase';
let galleryRequestSeq = 0, evidenceRequestSeq = 0;
const pending = {}, calls = [];
const api = (url) => { calls.push(url); return new Promise((res, rej) => { pending[url] = {res, rej}; }); };
const tick = () => new Promise((r) => setTimeout(r, 0));
const settle = async () => { for (let i = 0; i < 4; i++) await tick(); };
const view = () => { const h = el.gallerygrid.innerHTML;
  return h.includes('gallery-card') ? 'CARD:' + (h.match(/<b>(.*?)<\/b>/) || [])[1] : 'EMPTY'; };
%(fns)s
const D = %(data)s;
const ev = (c) => '/api/evidence?case_id=' + c, gal = (c) => '/api/cases/' + c + '/gallery';
const reset = () => { for (const k of Object.keys(pending)) delete pending[k]; };
const answer = async (url, value, fail) => {   // resolve a request if it exists
  await settle();
  if (pending[url]) { fail ? pending[url].rej(value) : pending[url].res(value); await settle(); }
};
(async () => {
  const out = {};
  // 1. existing capture is rendered when its case is selected
  reset(); activeCaseId = D.cid; loadEvidence();
  await answer(ev(D.cid), D.evidence); await answer(gal(D.cid), D.gallery);
  out.existing = view(); out.thumb = el.gallerygrid.innerHTML.includes(D.gallery.items[0].thumb_url);
  out.download = el.gallerygrid.innerHTML.includes(D.gallery.items[0].download_url);
  out.list_rendered = el.evidencelist.innerHTML.length > 0;
  // 2. a new capture becomes visible through the refresh the capture handler calls
  const more = JSON.parse(JSON.stringify(D.gallery));
  more.items.unshift({...more.items[0], id: 99, evidence_id: 99, title: 'New capture'});
  reset(); loadEvidence();
  await answer(ev(D.cid), D.evidence); await answer(gal(D.cid), more);
  out.after_new_capture = view();
  // 3. A slow, B answers first: B must not show A's evidence
  reset(); activeCaseId = 1; loadGallery(); const a1 = pending[gal(1)];
  activeCaseId = 2; loadGallery(); const b1 = pending[gal(2)];
  b1.res({case_id: 2, items: [], count: 0}); await settle(); a1.res(D.gallery); await settle();
  out.b_selected_a_late = view(); out.b_cache = galleryCache.length;
  // 4. B slow, A (has the capture) answers first: a late empty B must not wipe A
  reset(); activeCaseId = 2; loadGallery(); const b2 = pending[gal(2)];
  activeCaseId = 1; loadGallery(); const a2 = pending[gal(1)];
  a2.res(D.gallery); await settle(); b2.res({case_id: 2, items: [], count: 0}); await settle();
  out.a_selected_b_late = view();
  // 5. stale *failure* of an old case must not blank the current case
  reset(); activeCaseId = 2; loadGallery(); const b3 = pending[gal(2)];
  activeCaseId = 1; loadGallery(); const a3 = pending[gal(1)];
  a3.res(D.gallery); await settle(); b3.rej(new Error('boom')); await settle();
  out.stale_failure = view();
  // 6. case changed with no newer request: the old response is dropped
  reset(); galleryCache = []; el.gallerygrid.innerHTML = '';
  activeCaseId = 1; loadGallery(); const a4 = pending[gal(1)]; activeCaseId = 3;
  a4.res(D.gallery); await settle();
  out.dropped_when_case_changed = view();
  // 7. gallery loads even when the evidence-list request fails
  reset(); activeCaseId = D.cid; galleryCache = []; galleryState = 'ok'; el.gallerygrid.innerHTML = '';
  loadEvidence();
  await answer(ev(D.cid), new Error('list failed'), true); await answer(gal(D.cid), D.gallery);
  out.gallery_independent_of_list = view();
  // 8. stale evidence list of another case is not rendered
  reset(); el.evidencelist.innerHTML = 'CASE-B-LIST';
  activeCaseId = 1; loadEvidence(); await settle(); const l1 = pending[ev(1)];
  activeCaseId = 2; loadEvidence(); await settle(); const l2 = pending[ev(2)];
  l2.res([]); await settle(); const afterB = el.evidencelist.innerHTML;
  l1.res(D.evidence); await settle();
  out.list_stale_ignored = el.evidencelist.innerHTML === afterB;
  console.log(JSON.stringify(out));
})();
"""


def _flow(data):
    i18n = re.search(r"const I18N = (\{[\s\S]*?\n\});", JS).group(1)
    fns = "\n".join(_function_source(n) for n in (
        "galleryCard", "galleryEmptyKey", "galleryEmptyState",
        "renderGallery", "loadGallery", "renderEvidence", "loadEvidence"))
    script = "(async () => {" + FLOW_HARNESS % {
        "i18n": json.dumps(i18n), "fns": fns,
        "data": json.dumps(data)} + "})();"
    out = subprocess.run(["node"], input=script, capture_output=True,
                         text=True, encoding="utf-8", check=True,
                         timeout=60).stdout
    return json.loads(out)


PNG = b"\x89PNG\r\n\x1a\n" + b"synthetic-screenshot"


class _EvidenceCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._env = mock.patch.dict(os.environ, {"DATA_DIR": tempfile.mkdtemp(prefix="osint-fix04-")})
        cls._env.start()
        cls.addClassCleanup(cls._env.stop)
        main._rate.clear()
        db.init_db()
        for name, role in (("f4owner", "investigator"),
                           ("f4other", "investigator"),
                           ("f4viewer", "viewer"), ("f4admin", "admin")):
            try:
                auth.create_user(name, f"{name}-password-123", role)
            except Exception:
                pass
        cls.clients = {}
        for name in ("f4owner", "f4other", "f4viewer", "f4admin"):
            c = TestClient(main.app)
            c.__enter__()
            cls.addClassCleanup(c.__exit__, None, None, None)
            assert c.post("/api/auth/login", json={
                "username": name, "password": f"{name}-password-123"}
            ).status_code == 200
            cls.clients[name] = c
        owner = cls.clients["f4owner"]
        cls.cid = owner.post("/api/cases",
                             json={"title": "D4 private case"}).json()["id"]
        sha = hashlib.sha256(PNG).hexdigest()
        with db.connect() as conn:
            cls.eid = conn.execute(
                "INSERT INTO web_evidence (case_id, url, final_url, title,"
                " captured_by, captured_at, screenshot_sha256) "
                "VALUES (?,?,?,?,?,?,?)",
                (cls.cid, "https://example.com/", "https://example.com/",
                 "Example capture", "f4owner", db.utcnow(), sha)).lastrowid
        folder = db.data_dir() / "evidence" / str(cls.eid)
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "screenshot.png").write_bytes(PNG)


@unittest.skipUnless(shutil.which("node"), "node not available")
class GalleryRealDataFlow(_EvidenceCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        owner = cls.clients["f4owner"]
        cls.data = {
            "cid": cls.cid,
            "evidence": owner.get(f"/api/evidence?case_id={cls.cid}").json(),
            "gallery": owner.get(f"/api/cases/{cls.cid}/gallery").json()}
        cls.flow = _flow(cls.data)

    def test_api_item_matches_the_reported_d4_shape(self):
        item = self.data["gallery"]["items"][0]
        self.assertEqual(self.data["gallery"]["count"], 1)
        self.assertTrue(item["is_image"])
        self.assertEqual(item["kind"], "web_evidence")
        self.assertEqual(item["thumb_url"],
                         f"/api/evidence/{self.eid}/files/screenshot.png")
        self.assertEqual(self.clients["f4owner"].get(item["thumb_url"])
                         .status_code, 200)

    def test_existing_capture_is_rendered_and_mapped(self):
        self.assertEqual(self.flow["existing"], "CARD:Example capture")
        self.assertTrue(self.flow["thumb"])      # thumb_url -> <img src>
        self.assertTrue(self.flow["download"])   # download_url -> link
        self.assertTrue(self.flow["list_rendered"])

    def test_new_capture_is_visible_after_the_capture_refresh(self):
        self.assertEqual(self.flow["after_new_capture"], "CARD:New capture")

    def test_out_of_order_responses_never_show_stale_evidence(self):
        self.assertEqual(self.flow["b_selected_a_late"], "EMPTY")
        self.assertEqual(self.flow["b_cache"], 0)
        self.assertEqual(self.flow["a_selected_b_late"], "CARD:Example capture")
        self.assertEqual(self.flow["stale_failure"], "CARD:Example capture")
        self.assertEqual(self.flow["dropped_when_case_changed"], "EMPTY")
        self.assertTrue(self.flow["list_stale_ignored"])

    def test_gallery_loads_even_if_the_evidence_list_request_fails(self):
        self.assertEqual(self.flow["gallery_independent_of_list"],
                         "CARD:Example capture")


class EvidenceAccessAndIntegrityUnchanged(_EvidenceCase):
    def test_access_control(self):
        expected = {"f4owner": 200, "f4admin": 200, "f4other": 403,
                    "f4viewer": 403}
        for user, status in expected.items():
            c = self.clients[user]
            for url in (f"/api/cases/{self.cid}/gallery",
                        f"/api/evidence?case_id={self.cid}",
                        f"/api/evidence/{self.eid}/files/screenshot.png"):
                self.assertEqual(c.get(url).status_code, status, (user, url))
            self.assertEqual(c.post(f"/api/evidence/{self.eid}/verify")
                             .status_code, status, user)

    def test_integrity_check_detects_tampering(self):
        owner = self.clients["f4owner"]
        path = db.data_dir() / "evidence" / str(self.eid) / "screenshot.png"
        verdict = owner.post(f"/api/evidence/{self.eid}/verify").json()
        self.assertEqual(verdict["files"]["screenshot.png"]["status"], "ok")
        try:
            path.write_bytes(b"tampered")
            verdict = owner.post(f"/api/evidence/{self.eid}/verify").json()
            self.assertEqual(verdict["files"]["screenshot.png"]["status"],
                             "MISMATCH")
            self.assertFalse(verdict["match"])
        finally:
            path.write_bytes(PNG)


if __name__ == "__main__":
    unittest.main()
