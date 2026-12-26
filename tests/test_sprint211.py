"""v2.26.0 menu auto-close: DOM behaviour of the menu manager block in
static/app.js, exercised in Node against a minimal fake DOM (the real
browser check is the Playwright screenshot run), plus wiring checks."""
import pathlib
import shutil
import subprocess
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
APP_JS = (ROOT / "static/app.js").read_text(encoding="utf-8")

NODE_SCRIPT = r"""
const fs = require('fs');
const src = fs.readFileSync(process.argv[1], 'utf8');
const start = src.indexOf('v2.21.1 menu auto-close');
const end = src.indexOf('/* Autosave drafts');
if (start < 0 || end < 0) { console.error('menu block not found'); process.exit(2); }
const block = src.slice(src.lastIndexOf('/*', start), end);

/* ---- minimal fake DOM ---- */
const all = [];
function splitTop(sel) {
  const out = []; let depth = 0, cur = '';
  for (const ch of sel) {
    if (ch === '[') depth++; if (ch === ']') depth--;
    if (ch === ',' && depth === 0) { out.push(cur); cur = ''; } else cur += ch;
  }
  if (cur) out.push(cur);
  return out;
}
function matchSimple(el, part) {
  const re = /(^[a-zA-Z][\w-]*)|#([\w-]+)|\.([\w-]+)|\[([\w-]+)(?:="([^"]*)")?\]/g;
  let m, any = false;
  while ((m = re.exec(part))) {
    any = true;
    if (m[1] && el.tagName !== m[1].toUpperCase()) return false;
    if (m[2] && el.id !== m[2]) return false;
    if (m[3] && !el.classes.has(m[3])) return false;
    if (m[4]) {
      if (m[4] === 'open') { if (!el.open) return false; }
      else if (!(m[4] in el.attrs)) return false;
      else if (m[5] !== undefined && el.attrs[m[4]] !== m[5]) return false;
    }
  }
  return any;
}
function matchParts(el, parts) {
  if (!el || !matchSimple(el, parts[parts.length - 1])) return false;
  if (parts.length === 1) return true;
  const comb = parts[parts.length - 2], rest = parts.slice(0, -2);
  if (comb === '>') return !!el.parentElement && matchParts(el.parentElement, rest);
  let a = el.parentElement;
  while (a) { if (matchParts(a, rest)) return true; a = a.parentElement; }
  return false;
}
class El {
  constructor(tag, id = '', classes = [], parent = null, attrs = {}) {
    this.tagName = tag.toUpperCase(); this.id = id;
    this.classes = new Set(classes); this.parentElement = parent;
    this.attrs = { ...attrs }; if (id) this.attrs.id = id;
    this.children = []; this.style = {}; this.open = false; this.nodeType = 1;
    if (parent) parent.children.push(this);
    const self = this;
    this.classList = {
      add: (...c) => c.forEach((x) => self.classes.add(x)),
      remove: (...c) => c.forEach((x) => self.classes.delete(x)),
      contains: (c) => self.classes.has(c),
      toggle: (c, force) => {
        const on = force === undefined ? !self.classes.has(c) : !!force;
        if (on) self.classes.add(c); else self.classes.delete(c);
        return on;
      },
    };
    all.push(this);
  }
  setAttribute(k, v) { this.attrs[k] = String(v); }
  getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; }
  matches(sel) {
    return splitTop(sel).some((s) =>
      matchParts(this, s.trim().replace(/\s*>\s*/g, ' > ').split(/\s+/)));
  }
  closest(sel) {
    let e = this;
    while (e) { if (e.matches && e.matches(sel)) return e; e = e.parentElement; }
    return null;
  }
}
const byId = {};
function el(tag, id, classes, parent, attrs) {
  const e = new El(tag, id, classes, parent, attrs);
  if (id) byId[id] = e;
  return e;
}
const body = el('body');
const headerMenu = el('button', 'headermenu', [], body);
const headerMore = el('div', 'headermore', ['headermore'], body);
const settingsBtn = el('button', 'settingsbtn', [], headerMore);
const langSelect = el('select', 'langselect', [], headerMore);
const tabsNav = el('nav', 'section-tabs', ['tabs'], body);
const tabsMore = el('button', 'tabs-more', [], tabsNav);
const graphTab = el('button', '', [], tabsNav, { 'data-tab': 'graph' });
const moreDet = el('details', '', ['more-actions'], body);
const moreSummary = el('summary', '', [], moreDet);
const pinBtn = el('button', '', [], moreDet, { 'data-pin': '1' });
const confSel = el('select', '', [], moreDet, { 'data-conf': '1' });
const assignSel = el('select', '', [], moreDet, { 'data-assign': '1' });
const shareDet = el('details', '', ['share-panel'], body);
const shareSummary = el('summary', '', [], shareDet);
const shareUserSel = el('select', '', [], shareDet, { 'data-share-user-sel': '1' });
const shareSend = el('button', '', [], shareDet, { 'data-share-send': '1' });
const caselist = el('div', 'caselist', [], body);
const caseItem = el('div', '', ['caseitem'], caselist, { 'data-case': '1' });
const editBtn = el('button', '', [], caseItem, { 'data-edit': '1' });
const recentbox = el('div', 'recentbox', [], body);
const recentItem = el('div', '', ['invitem'], recentbox, { 'data-recent': '1' });
const exportSec = el('section', 'section-export', [], body);
const exportZip = el('button', 'exportzip', [], exportSec);
const outside = el('div', 'outside', [], body);
for (const id of ['guidepanel', 'notifpanel', 'palettepanel', 'welcomepanel',
                  'changepasspanel', 'confirmpanel', 'lightbox'])
  el('div', id, ['overlay', 'hidden'], body);
el('button', 'cp_close', [], byId.changepasspanel);

const handlers = { click: [], change: [], keydown: [] };
const document = {
  body,
  querySelectorAll: (sel) => all.filter((e) => e.matches(sel)),
  addEventListener: (type, fn) => handlers[type].push(fn),
};
const window = { innerWidth: 390 };
const $ = (id) => byId[id] || null;
let confirmClosed = null, accordionCalls = [];
function closeConfirm(v) { confirmClosed = v; byId.confirmpanel.classList.add('hidden'); }
function closePalette() { byId.palettepanel.classList.add('hidden'); }
function closeGuide() { byId.guidepanel.classList.add('hidden'); }
function openAccordion(acc) { accordionCalls.push(acc); }

eval(block);

let failures = 0;
function check(name, cond) {
  console.log((cond ? 'PASS ' : 'FAIL ') + name);
  if (!cond) failures++;
}
function click(target) {
  handlers.click.forEach((fn) => fn({ target }));
  if (target.onclick) target.onclick();
  if (target.tagName === 'SUMMARY') target.parentElement.open = !target.parentElement.open;
}
const headerOpen = () => headerMore.classList.contains('open');
const tabsOpen = () => tabsNav.classList.contains('show-advanced');

/* Reported bug: phone More -> Settings leaves the menu covering screen */
click(headerMenu);
check('header menu opens', headerOpen() && headerMenu.getAttribute('aria-expanded') === 'true');
click(settingsBtn);
check('choice (Settings) closes header menu immediately',
  !headerOpen() && headerMenu.getAttribute('aria-expanded') === 'false');

/* Outside tap + Esc */
click(headerMenu); click(outside);
check('outside tap closes header menu', !headerOpen());
click(headerMenu);
handlers.keydown.forEach((fn) => fn({ key: 'Escape' }));
check('Esc closes header menu', !headerOpen()
  && headerMenu.getAttribute('aria-expanded') === 'false');

/* Language select: opening tap keeps menu, choosing closes it */
click(headerMenu); click(langSelect);
check('select opening tap keeps header menu', headerOpen());
handlers.change.forEach((fn) => fn({ target: langSelect }));
check('language choice closes header menu', !headerOpen());

/* Tabs More: opening closes header; picking a tab closes tabs menu */
click(headerMenu); click(tabsMore);
check('opening tabs menu closes header menu', tabsOpen() && !headerOpen()
  && tabsMore.getAttribute('aria-expanded') === 'true');
click(graphTab);
check('tab choice closes tabs menu', !tabsOpen()
  && tabsMore.getAttribute('aria-expanded') === 'false');

/* Result More actions: action button closes; step selects stay */
moreDet.open = true; click(pinBtn);
check('result action closes more-actions', !moreDet.open);
moreDet.open = true; click(assignSel);
check('assign select tap keeps more-actions', moreDet.open);
handlers.change.forEach((fn) => fn({ target: assignSel }));
check('assign select choice keeps more-actions (button still needed)', moreDet.open);
handlers.change.forEach((fn) => fn({ target: confSel }));
check('confidence choice closes more-actions', !moreDet.open);
moreDet.open = true; click(outside);
check('outside tap closes more-actions', !moreDet.open);

/* Share panel: recipient select stays, send closes; one menu at a time */
shareDet.open = true; click(shareUserSel);
check('share recipient select keeps panel', shareDet.open);
click(shareSend);
check('share send closes panel', !shareDet.open);
click(headerMenu); moreDet.open = true;
click(shareSummary);
check('opening share summary closes header + more-actions',
  shareDet.open && !headerOpen() && !moreDet.open);
handlers.keydown.forEach((fn) => fn({ key: 'Escape' }));
check('Esc closes share panel', !shareDet.open);

/* Sidebar accordion choices collapse on phone, not on desktop/edit */
accordionCalls = []; click(caseItem);
check('phone case choice collapses accordion', accordionCalls.join() === '');
accordionCalls = []; click(editBtn);
check('phone edit-case keeps accordion (form inside)', accordionCalls.length === 0);
accordionCalls = []; click(recentItem);
check('phone recent choice collapses accordion', accordionCalls.join() === '');
accordionCalls = []; click(exportZip);
check('phone export choice collapses accordion', accordionCalls.join() === '');
window.innerWidth = 1440; accordionCalls = []; click(caseItem);
check('desktop case choice keeps sidebar accordion', accordionCalls.length === 0);
window.innerWidth = 390;

/* Overlays: backdrop tap + Esc; forced password change cannot dismiss */
byId.guidepanel.classList.remove('hidden');
handlers.click.forEach((fn) => fn({ target: byId.guidepanel }));
check('backdrop tap closes guide overlay', byId.guidepanel.classList.contains('hidden'));
byId.notifpanel.classList.remove('hidden');
handlers.keydown.forEach((fn) => fn({ key: 'Escape' }));
check('Esc closes notifications overlay', byId.notifpanel.classList.contains('hidden'));
byId.changepasspanel.classList.remove('hidden');
byId.cp_close.style.display = 'none';
handlers.click.forEach((fn) => fn({ target: byId.changepasspanel }));
handlers.keydown.forEach((fn) => fn({ key: 'Escape' }));
check('forced password change survives backdrop/Esc',
  !byId.changepasspanel.classList.contains('hidden'));
byId.cp_close.style.display = '';
handlers.keydown.forEach((fn) => fn({ key: 'Escape' }));
check('Esc closes voluntary password change',
  byId.changepasspanel.classList.contains('hidden'));

process.exit(failures ? 1 : 0);
"""


class MenuAutoCloseDom(unittest.TestCase):
    def test_dom_behaviour_in_node(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("node not available")
        proc = subprocess.run(
            [node, "-e", NODE_SCRIPT, str(ROOT / "static/app.js")],
            capture_output=True, text=True, encoding="utf-8",
            errors="replace", timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertNotIn("FAIL", proc.stdout)
        self.assertGreaterEqual(proc.stdout.count("PASS"), 20)


class MenuAutoCloseWiring(unittest.TestCase):
    def test_single_tab_handler_and_guard(self):
        self.assertEqual(APP_JS.count(
            'querySelectorAll(".tabs button[data-tab]").forEach((btn)'), 1)
        self.assertNotIn('querySelectorAll(".tabs button")', APP_JS)
        self.assertIn("if (!name || !document.querySelector", APP_JS)
        for loader in ("loadEvidence()", "loadPivots()", "loadGraph()",
                       "bindTimelineControls()", "bindMapControls()",
                       "loadAudit()"):
            self.assertIn(f'if (name === ', APP_JS)
            self.assertIn(loader, APP_JS)

    def test_screen_changes_close_menus(self):
        for fn in ("function openSettings(tab) {\n  closeAllMenus();",
                   "function closeSettings(updateHash = true, restore = false) {\n  closeAllMenus();",
                   "function activateCaseTab(name, focusPane = false, opts = {}) {",
                   'closeAllMenus(); closeOverlays("guidepanel");',
                   'closeAllMenus(); closeOverlays("palettepanel");',
                   'closeAllMenus(); closeOverlays("notifpanel");',
                   'closeAllMenus(); closeOverlays("changepasspanel");'):
            self.assertIn(fn, APP_JS)

    def test_share_panel_not_reopened_after_choice(self):
        # only the sticky Share button opens the share panel; send/revoke
        # do not (v2.31.15 export panel legitimately stays open too)
        self.assertEqual(APP_JS.count("panel.open = true"), 4)
        self.assertIn("details.export-panel", APP_JS)
        self.assertIn('showToast(t("share_revoked"))', APP_JS)
        self.assertIn('share_revoked: "Η κοινοποίηση ανακλήθηκε."', APP_JS)
        self.assertIn('share_revoked: "Sharing revoked."', APP_JS)

    def test_action_feedback_toasts(self):
        for needle in ('showToast(t(v.match ? "hash_match" : "hash_mismatch"))',
                       'showToast(btn.textContent)',
                       'showToast(r.summary)',
                       'showToast(t("copied"))',
                       'showToast(t("mc_saved"))'):
            self.assertIn(needle, APP_JS)

    def test_version_2211(self):
        from app.paths import VERSION
        self.assertEqual(VERSION, "2.31.23")
        self.assertIn("Version 2.31.23",
                      (ROOT / "README.md").read_text(encoding="utf-8"))
        self.assertIn("## 2.31.23",
                      (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"))
        wf = (ROOT / ".github/workflows/build-local.yml").read_text(
            encoding="utf-8")
        self.assertIn("tools/release_tools.py preflight", wf)  # BUILD-004 shared naming
        self.assertIn("tools/release_tools.py smoke", wf)  # BUILD-002 strict smoke


if __name__ == "__main__":
    unittest.main()
