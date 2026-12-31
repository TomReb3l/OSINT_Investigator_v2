"""QA-009/012/013/016/017/018 + export/clipboard frontend v1.0.0.

Node executes the real pure/state-machine code extracted from static/app.js;
static assertions pin HTML/CSS wiring and edition branding/language defaults.
No backend, network, deploy or push is involved.
"""
import pathlib
import shutil
import subprocess
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
JS = (ROOT / "static/app.js").read_text(encoding="utf-8")
HTML = (ROOT / "static/index.html").read_text(encoding="utf-8")
CSS = (ROOT / "static/styles.css").read_text(encoding="utf-8")

NODE_SCRIPT = r"""
const fs = require('fs');
const src = fs.readFileSync(process.argv[1], 'utf8');
function extract(a, b) {
  const i = src.indexOf(a), j = src.indexOf(b, i);
  if (i < 0 || j < 0) { console.error('missing extract', a, b); process.exit(2); }
  return src.slice(i, j);
}
let failures = 0;
const check = (name, cond) => {
  console.log((cond ? 'PASS ' : 'FAIL ') + name);
  if (!cond) failures++;
};

/* --- I18N + shared helpers --- */
eval(extract('const esc =', 'const cardInputs') + ';globalThis.esc=esc;');
eval(extract('const I18N =', '\nlet lang =') + ';globalThis.I18N=I18N;');
let lang = 'el';
eval(extract('function t(key', '/* Canonical DB values'));
eval(extract('const CONFIDENCE_KEYS =', 'function applyStaticI18n') + ';globalThis.EXPORT_PROTECTIONS=EXPORT_PROTECTIONS;');
check('I18N parity', Object.keys(I18N.el).length === Object.keys(I18N.en).length
  && Object.keys(I18N.el).every(k => k in I18N.en));
for (const key of ['protection_standard','protection_partial','protection_strict',
  'protection_standard_desc','protection_partial_desc','protection_strict_desc',
  'social_config_before','social_config_after','search_cancelled_user',
  'search_superseded','search_cancelled_navigation','image_retry',
  'image_cancel','sum_created_utc','sum_created_local','sum_copied_utc',
  'sum_copied_local']) {
  check('i18n ' + key, !!I18N.el[key] && !!I18N.en[key] && I18N.el[key] !== I18N.en[key]);
}
check('protection normalize', normalizeProtection('strict') === 'strict'
  && normalizeProtection('bogus') === 'standard' && normalizeProtection(true) === 'partial');
check('protection query full', protectionQuery('standard') === 'protection=standard&redacted=false');
check('protection query strict legacy-safe',
  protectionQuery('strict') === 'protection=strict&redacted=true');
check('protection body', JSON.stringify(protectionBody('partial'))
  === JSON.stringify({protection:'partial', redacted:true}));
const selectorEl = exportProtectionSelectorHtml('x-protection', 'strict', 'x');
check('selector 3 options', (selectorEl.match(/type="radio"/g) || []).length === 3
  && selectorEl.includes('value="standard"') && selectorEl.includes('value="partial"')
  && selectorEl.includes('value="strict"') && selectorEl.includes('checked'));
lang = 'en';
const selectorEn = exportProtectionSelectorHtml('x-protection', 'standard', 'x');
check('selector EN descriptions', selectorEn.includes('Standard export')
  && selectorEn.includes('Strict redaction')
  && selectorEn.includes('Internal/authorised use only'));
lang = 'el';
check('selector EL descriptions', selectorEl.includes('Αυστηρή απόκρυψη') && selectorEl.includes('Κανονική εξαγωγή') && selectorEl.includes('Μερική απόκρυψη'));
check('localized status unknown fallback', sourceStatusLabel('weird-status') === I18N.el.status_unknown);
check('localized confidence', localizedConfidence('possible') === I18N.el.status_possible
  && localizedConfidence('unknown') === I18N.el.status_unknown);
check('manual field localized', manualFieldLabel('vehicle_status') === I18N.el.manual_field_vehicle_status);
const counters = sourceCounters([
  {status:'success'},{status:'no-result'},{status:'failed'},{status:'timeout'},
  {status:'authentication-error'},{status:'quota-exceeded'},{status:'skipped'},
  {status:'requires-key'},{status:'link-only'},{status:'mystery'}]);
check('local counters reconcile', counters.total === 10 && counters.answered === 2
  && counters.failed === 2 && counters.auth === 1 && counters.quota === 1
  && counters.skipped === 2 && counters.link === 1 && counters.unknown === 1
  && counters.answered + counters.failed + counters.auth + counters.quota
     + counters.skipped + counters.link + counters.unknown === counters.total);
check('UTC parse/format', formatUtcDate('2026-12-26 10:00:00') === '2026-12-26 10:00:00 UTC');
check('local format present', formatLocalDate('2026-12-26 10:00:00').length > 10);

/* --- cancellation distinctions --- */
eval(extract('function cancelRun(ctx', 'function beginRun(route)'));
const mkCtx = reason => ({cancelReason: reason,
  controller: {signal:{aborted:false}, abort(){ this.signal.aborted = true; }}});
check('cancel user distinct', runCancellationMessage(mkCtx('user'), new Error('AbortError'))
  === I18N.el.search_cancelled_user);
check('cancel superseded distinct', runCancellationMessage(mkCtx('superseded'), null)
  === I18N.el.search_superseded);
check('cancel navigation distinct', runCancellationMessage(mkCtx('navigation'), null)
  === I18N.el.search_cancelled_navigation);
check('timeout distinct', runCancellationMessage(mkCtx(''), new Error('timed out'))
  === I18N.el.search_timed_out);
check('network distinct', runCancellationMessage(mkCtx(''), new TypeError('Failed to fetch'))
  === I18N.el.search_network_failed);

/* --- social transparency before/after --- */
eval(extract('const SOCIAL_PLATFORMS =', 'function renderSocialPlatforms()') + ';globalThis.SOCIAL_PLATFORMS=SOCIAL_PLATFORMS;');
function displayResult(inv) {
  return (inv && inv.result_i18n && inv.result_i18n[lang]) || (inv && inv.result) || {};
}
let me = {version:'1.9.12', social_enabled:true};
let profile = 'standard';
const scanProfile = () => profile;
const cfg = socialConfigSnapshot();
check('social config 13+33=46', cfg.auto.length === 13 && cfg.manual.length === 33 && cfg.total === 46);
const before = socialConfigHtml('before');
check('social before transparency', before.includes('data-social-config="before"')
  && before.includes('13') && before.includes('33') && before.includes('GitHub')
  && before.includes('Instagram'));
profile = 'passive';
check('passive disables automatic checks', socialConfigHtml('before').includes('έλεγχοι: 0'));
profile = 'standard';
const socialInv = {type:'username', result:{sections:[{items:[
  {label:'GitHub', status:'found'}, {label:'GitLab', status:'not-found'},
  {label:'Roblox', status:'unknown'}]}], source_status:[]}};
const after = socialConfigHtml('after', socialInv);
check('social after transparency', after.includes('data-social-config="after"')
  && after.includes('1 βρέθηκαν') && after.includes('1 δεν βρέθηκαν')
  && after.includes('33 δεν ελέγχθηκαν'));

/* --- clipboard traceability / UTC / local / protection --- */
eval(extract('function typeLabel(type)', '/* v2.29.0: investigator choice'));
check('explicit company badge', lockedShownType('company', 'person') === 'company');
check('company VAT override', lockedShownType('company', 'taxid') === 'taxid');
check('Greek partial description', I18N.el.protection_partial_desc.includes('ονόματα χρήστη'));

eval(extract('function maskSensitiveText', '/* QA-007:'));
const inv = {id:42, case_id:7, case_title:'Case Alpha', target:'person@example.com',
  type:'email', created_at:'2026-12-26 10:00:00', created_by:'investigator1',
  sha256:'abc123', demo_ephemeral:true,
  result:{target:'person@example.com', type:'email',
    summary:'person@example.com found',
    sections:[{title:'x', items:[{label:'Email', value:'person@example.com'},
      {label:'API key', value:'SECRET'}]}],
    source_status:[{name:'DNS', status:'success'},
      {name:'Pulsedive', status:'authentication-error', http_status:401}],
    caveats:['Indication only']}};
const copiedAt = new Date('2026-12-26T12:00:00Z');
const full = buildInvestigationSummary(inv, {protection:'standard', copiedAt});
check('clipboard traceability', full.includes('42') && full.includes('Case Alpha')
  && full.includes('investigator1') && full.includes('abc123')
  && full.includes('1.9.12') && full.includes('(standard)'));
check('clipboard UTC+local', full.includes('2026-12-26 10:00:00 UTC')
  && full.includes(I18N.el.sum_created_local)
  && full.includes('2026-12-26 12:00:00 UTC')
  && full.includes(I18N.el.sum_copied_local));
check('clipboard counters/status', full.includes('2 σύνολο')
  && full.includes('Pulsedive: ' + I18N.el.src_authentication_error + ' (HTTP 401)'));
check('clipboard no secret', !full.includes('SECRET'));
const anon = buildInvestigationSummary(inv, {protection:'strict', copiedAt});
check('clipboard strict masks identity', !anon.includes('person@example.com')
  && !anon.includes('Case Alpha') && !anon.includes('investigator1')
  && anon.includes('(strict)'));
lang = 'en';
const enSummary = buildInvestigationSummary(inv, {protection:'partial', copiedAt});
check('clipboard EN', enSummary.includes('Created (UTC)')
  && enSummary.includes('Copied (local time)') && enSummary.includes('(partial)'));
lang = 'el';

/* --- QA-017 image state machine with fake DOM/fetch --- */
class FakeClassList {
  constructor(){ this.set = new Set(); }
  add(x){ this.set.add(x); } remove(x){ this.set.delete(x); }
  contains(x){ return this.set.has(x); }
  toggle(x, force){ if (force === undefined) force = !this.set.has(x);
    force ? this.set.add(x) : this.set.delete(x); return force; }
}
class FakeEl {
  constructor(id){ this.id=id; this.classList=new FakeClassList();
    this.dataset={}; this.style={}; this.value=''; this.textContent='';
    this.innerHTML=''; this.disabled=false; this.checked=false;
    this.files=[]; this.handlers={}; this.alt=''; this.src=''; }
  addEventListener(name, fn){ this.handlers[name]=fn; }
  setAttribute(k,v){ this[k]=v; } getAttribute(k){ return this[k]; }
  removeAttribute(k){ delete this[k]; }
  querySelectorAll(){ return []; } querySelector(){ return null; }
  focus(){} scrollIntoView(){} click(){ if(this.onclick) this.onclick(); }
}
const els = {};
for (const id of ['runimage','image_retry','image_cancel','imagefile',
  'rphoto_demo_sample','rphoto_crop_download','rphoto_crop_use','rphoto_x',
  'rphoto_y','rphoto_w','rphoto_h','rphoto_add','rphoto_preview',
  'rphoto_preview_status','imageresult','rphoto_candidates','rphoto_msg',
  'rphoto_url','rphoto_username','rphoto_source','rphoto_note',
  'reverse-photo-panel','social_username','target','type']) els[id]=new FakeEl(id);
els.rphoto_x.value='0'; els.rphoto_y.value='0';
els.rphoto_w.value='100'; els.rphoto_h.value='100';
els.rphoto_source.value='Google Lens';
const $ = id => els[id] || null;
const document = { createElement: () => new FakeEl('created') };
const window = {};
const renderedInvestigations = new Map();
let activeCaseId = null, explicitType = '';
/* Redraw cached case rows even when the API refresh cannot finish. */
els.caselist = new FakeEl('caselist');
document.querySelectorAll = () => [];
eval(extract('const CASE_STATUS_KEYS', '/* QA-009') +
     extract('function userDisplayName', 'function renderUserbox') +
     extract('function tagChips', 'function parseTagInput') +
     extract('function renderCaseList', 'function renderCaseSelect') +
     extract('function priorityLabel', '// --- Cases ---'));
for (const language of ['en', 'el', 'en']) {
  lang = language;
  renderCaseList([{id:1, title:'QA', status:'ανοικτή', priority:'υψηλή',
                   created_by:'τοπικός χρήστης', investigation_count:2}]);
  const labels = lang === 'en'
    ? ['No case', 'General investigations', 'open', 'high', '2 investigations', 'Edit / close', 'local user']
    : ['Χωρίς υπόθεση', 'Γενικές έρευνες', 'ανοικτή', 'υψηλή', '2 έρευνες', 'Επεξεργασία / κλείσιμο', 'τοπικός χρήστης'];
  check('case labels ' + lang, labels.every(label => els.caselist.innerHTML.includes(label)));
}
lang = 'el';
const alert = () => {}; const showToast = () => {};
const isDemoUser = () => true;
const activateCaseTab = () => {}; const showView = () => {};
const runSocialSearch = () => {}; const runInvestigation = () => {};
const api = async () => ({});
const loadInvestigations = async () => {}; const loadCases = async () => {};
const renderInvestigation = data => `<div>${data.id || 'ephemeral'}</div>`;
const bindInvestigationActions = () => {};
class FileReader {
  readAsDataURL(file){ this.result=file.content; setTimeout(()=>this.onload(),0); }
}
class Image {
  set src(v){ this._src=v; }
  get src(){ return this._src; }
  async decode(){ if (String(this._src).includes('bad')) throw new Error('bad');
    this.naturalWidth=800; this.naturalHeight=600; }
}
class FormData { constructor(){ this.parts=[]; } append(k,v){ this.parts.push([k,v]); } }
let fetchCount = 0, fetchMode = 'ok', fetchGate = null;
const fetch = async (url, opts={}) => {
  fetchCount++;
  if (fetchMode === 'pending') {
    await new Promise((resolve, reject) => {
      fetchGate = resolve;
      opts.signal.addEventListener('abort', () => {
        const e = new Error('aborted'); e.name='AbortError'; reject(e);
      });
    });
  }
  if (fetchMode === 'fail') return {ok:false, status:500,
    json: async () => ({detail:'boom'})};
  return {ok:true, status:200, json: async () => ({id:99})};
};
eval(extract('/* QA-017 image recovery state machine.',
              '/* ------------------------------------------------------------ web evidence */')
  + ';globalThis.__imageState=imageState;globalThis.__rphotoCandidates=rphotoCandidates;'
  + 'Object.defineProperty(globalThis,"lastImageInvId",{configurable:true,get:()=>lastImageInvId});');
const imageState = globalThis.__imageState;
const rphotoCandidates = globalThis.__rphotoCandidates;

(async () => {
  {
    let message, status;
    const alert = value => { message = value; };
    const fetch = async () => ({ok:false, status:422, text:async () => '{"detail":"blocked"}'});
    const document = {createElement: () => ({setAttribute(){}, remove(){status=null;}})};
    const button = {after(el){status=el;}};
    eval(extract('function normalizeApiError', 'async function api('));
    eval(extract('async function downloadCaseZip', '$("exportzip").onclick'));
    const pending = downloadCaseZip(button, 'partial');
    check('ZIP preparing', button.disabled && status.textContent === t('preparing_export'));
    await pending;
    check('ZIP error and cleanup', message === 'blocked' && !button.disabled && !status);
  }
  const fileA = {name:'a.png', size:10, lastModified:1, type:'image/png',
    content:'data:image/png;base64,AAA'};
  const fileBad = {name:'bad.png', size:11, lastModified:2, type:'image/png',
    content:'data:image/png;base64,bad'};
  check('image select A', await setImageFile(fileA) === true
    && imageState.file === fileA && els.runimage.disabled === false);
  els.rphoto_x.value='10'; els.rphoto_x.handlers.input();
  check('crop change invalidates stale', els.imageresult.innerHTML === ''
    && imageState.crop.x === 10);
  els.imageresult.innerHTML = '<div>previous</div>';
  rphotoCandidates.push({url:'https://example.com/a', username:'', source:'Google Lens'});
  check('same image preserves crop/result/candidates',
    await setImageFile(fileA) === true && imageState.crop.x === 10
    && els.imageresult.innerHTML.includes('previous')
    && rphotoCandidates.length === 1);
  check('invalid new image preserves previous',
    await setImageFile(fileBad) === false && imageState.file === fileA
    && imageState.crop.x === 10 && els.imageresult.innerHTML.includes('previous'));
  // Same-file reselection: input is cleared so change can fire again.
  els.imagefile.files=[fileA]; els.imagefile.value='C:\\fakepath\\a.png';
  await els.imagefile.handlers.change({target: els.imagefile});
  check('same-file input cleared for retry', els.imagefile.value === ''
    && imageState.file === fileA);
  // Duplicate concurrent analysis is rejected; cancel preserves retry.
  fetchMode='pending'; fetchCount=0;
  const first = runImageAnalysis();
  const second = runImageAnalysis();
  check('no duplicate image analysis', await second === false && fetchCount === 1
    && els.image_cancel.classList.contains('hidden') === false);
  els.image_cancel.onclick();
  check('image cancel preserves retry', await first === false
    && imageState.file === fileA && imageState.failed === true
    && els.image_retry.classList.contains('hidden') === false
    && els.runimage.disabled === false);
  fetchMode='fail';
  check('image failure retry same file', await runImageAnalysis() === false
    && imageState.file === fileA && els.image_retry.disabled === false);
  fetchMode='ok';
  check('image retry succeeds', await runImageAnalysis() === true
    && lastImageInvId === 99 && els.imageresult.innerHTML.includes('99'));
  // Duplicate candidate guard.
  rphotoCandidates.length = 0;
  els.rphoto_url.value='https://example.com/person/';
  els.rphoto_username.value=''; els.rphoto_note.value='';
  await els.rphoto_add.onclick();
  await els.rphoto_add.onclick();
  check('no duplicate candidate', rphotoCandidates.length === 1
    && els.rphoto_msg.textContent === I18N.el.image_duplicate_candidate);
  console.log(failures ? `FAILURES ${failures}` : 'ALL PASS');
  process.exit(failures ? 1 : 0);
})().catch(e => { console.error(e); process.exit(3); });
"""


class Frontend23123Tests(unittest.TestCase):
    def test_version_and_wiring(self):
        self.assertIn("v1.9.12", HTML)
        self.assertIn("/static/app.js?v=1.9.12", HTML)
        self.assertIn("/static/styles.css?v=1.9.12", HTML)
        for token in ('id="social_config_before"',
                      'id="case_export_protection"',
                      'id="image_retry"', 'id="image_cancel"'):
            self.assertIn(token, HTML)
        self.assertNotIn('id="export_redacted"', HTML)
        for token in ("exportProtectionSelectorHtml", "protectionQuery(protection)",
                      "protectionBody(protection)", "sourceCounters(",
                      "socialConfigHtml(\"before\")",
                      "socialConfigHtml(\"after\", inv)",
                      "clearAllStaleResults()", "cancelRun(ctx, \"user\")",
                      "imageState", "image_duplicate_candidate",
                      "formatLocalDate", "formatUtcDate"):
            self.assertIn(token, JS)
        self.assertIn(".export-protection-grid", CSS)
        self.assertIn(".social-config-transparency", CSS)

    def test_edition_branding_and_language_default(self):
        # Checkout directory names are chosen by CI and say nothing about branding.
        self.assertIn('<html lang="en">', HTML)
        self.assertIn("logo-osint-128.png", HTML)
        self.assertNotIn("logo-argos", HTML)
        self.assertIn('let lang = "en"', JS)

    def test_empty_dossier_follows_language_changes(self):
        self.assertIn('data-i18n="dossier_empty">${esc(t("dossier_empty"))}', JS)
        self.assertIn('data-i18n-aria="case_workspace"', HTML)
        for label in ("Επίλεξε υπόθεση για να δεις τον φάκελό της.",
                      "Select a case to see its dossier."):
            self.assertIn(f'dossier_empty: "{label}"', JS)

    def test_interpol_visible_above_collapsed_details(self):
        render = JS.split("function renderInvestigation(inv)")[1]
        self.assertLess(render.index("esc(interpol.label)"), render.index("${detailsBox}"))
        self.assertIn("l !== interpol", render)
        self.assertIn("View-Red-Notices", render)

    def test_type_cards_keep_input_and_offer_person_for_full_names(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("node not available")
        script = """
const assert = require('node:assert/strict');
const src = require('fs').readFileSync(process.argv[1], 'utf8');
const read = (a,b) => src.slice(src.indexOf(a),src.indexOf(b,src.indexOf(a)));
const target = {value:'  Iris Samplev  ', dispatchEvent(){}, focus(){}};
const type = {};
const $ = id => id === 'target' ? target : type;
const SEARCH_CARDS = [{id:'all'}, {id:'person',type:'person'}, {id:'file'}];
const cardInputs = {};
let activeSearchCard = 'all', explicitType = '';
const t = key => key;
const renderSearchCards = () => {}, clearRunMessages = () => {};
eval(read('function selectSearchCard(', '\\nrenderSearchCards();'));
eval(read('function shouldOfferPersonType(', 'function updateTypeBadge('));
for (const card of ['person','file','all']) {
  selectSearchCard(card, true, {keepResult:true});
  assert.equal(target.value, '  Iris Samplev  ');
}
for (const name of ['Iris Samplev', 'Ίρις Δείγματος', "Iris O’Neil"]) {
  assert(shouldOfferPersonType(name, 'person'));
  assert(!shouldOfferPersonType(name, 'company'));
}
assert(!shouldOfferPersonType('example.org', 'domain'));
"""
        run = subprocess.run([node, "-e", script, str(ROOT / "static/app.js")],
                             capture_output=True, text=True, encoding="utf-8", timeout=30)
        self.assertEqual(run.returncode, 0, run.stderr)

    def test_cases_language_refresh(self):
        switch = JS.split("async function setLang(")[1].split("\n}")[0]
        self.assertIn("renderInvestigationList()", switch.split("await ")[0])
        self.assertIn("option.dataset[lang]", switch)
        self.assertIn("if (requestedLang !== lang) return", JS)
        rows = JS.split("function renderInvestigationList()")[1].split("\n}")[0]
        self.assertIn("typeLabel(inv.type)", rows)
        self.assertIn("esc(inv.target)", rows)

    def test_node_regressions(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("node not available")
        proc = subprocess.run(
            [node, "-e", NODE_SCRIPT, str(ROOT / "static/app.js")],
            capture_output=True, text=True, encoding="utf-8",
            errors="replace", timeout=30)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("ALL PASS", proc.stdout)


if __name__ == "__main__":
    unittest.main()

