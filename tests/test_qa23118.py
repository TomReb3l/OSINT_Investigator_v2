"""ARGOS QA001-003 remediation regression tests (v2.31.24)."""
import asyncio
import pathlib
import shutil
import subprocess
import unittest
from unittest.mock import AsyncMock, patch

import httpx
from pydantic import ValidationError

from app import lookups, main
from app.paths import VERSION

ROOT = pathlib.Path(__file__).resolve().parent.parent
JS = (ROOT / "static/app.js").read_text(encoding="utf-8")

NODE_SCRIPT = r"""
const fs = require('fs');
const src = fs.readFileSync(process.argv[1], 'utf8');
function extract(startNeedle, endNeedle) {
  const a = src.indexOf(startNeedle), b = src.indexOf(endNeedle, a);
  if (a < 0 || b < 0) { console.error('missing', startNeedle); process.exit(2); }
  return src.slice(a, b);
}
let failures = 0;
const check = (name, cond) => { console.log((cond?'PASS ':'FAIL ')+name); if(!cond) failures++; };
const t = (k, vars={}) => k === 'error_status' ? `Error ${vars.status}` : k;
const esc = (s) => String(s ?? '');
eval(extract('function normalizeApiError', 'async function api('));
check('string detail', normalizeApiError({detail:'Nope'},400)==='Nope');
check('array detail', normalizeApiError({detail:[{loc:['body','target'],msg:'Field required'}]},422)==='invalid_target');
check('object detail', normalizeApiError({detail:{msg:'Bad input'}},422)==='Bad input');
check('nested errors', normalizeApiError({errors:[{message:'A'},{detail:{msg:'B'}}]},422)==='A; B');
check('object fallback no raw', normalizeApiError({detail:{x:1}},500)==='Error 500');
check('no object object anywhere', ![{detail:[{}]},{detail:{}},null].some(x=>normalizeApiError(x,422).includes('[object Object]')));

/* Minimal DOM + stubs, then real routing/run functions from app.js. */
class El {
  constructor(id='') { this.id=id; this.innerHTML=''; this.textContent=''; this.value='';
    this.disabled=false; this.dataset={}; this.classList={toggle(){},add(){},remove(){},contains(){return false}}; }
  focus() { this.focused=true; }
  setAttribute(k,v){(this.attrs??={})[k]=v} removeAttribute(k){if(this.attrs)delete this.attrs[k]}
  dispatchEvent() {}
  addEventListener() {}
  querySelector(sel) {
    if (!this._q) this._q={};
    if (!this._q[sel]) this._q[sel]=new El();
    return this._q[sel];
  }
  scrollIntoView() {}
}
const ids=['result','duplicatebox','runerror','social_result','social_duplicatebox','social_error',
'darkweb_result','darkweb_duplicatebox','darkweb_error','target','social_username','darkweb_target',
'type','confidence','plate_country','run','social_run','darkweb_run','mode-investigate','mode-quick',
'hero-title','quick-note','activecase','app','social_run','darkweb_run'];
const byId={}; ids.forEach(id=>byId[id]=new El(id));
byId.confidence.value='x'; byId.plate_country.value='GR';
const $=(id)=>byId[id]||null;
const document={querySelector:()=>new El(),querySelectorAll:()=>[],addEventListener(){}};
const window={scrollTo(){},matchMedia:()=>({matches:false})};
let currentView='home', heroMode='investigate', explicitType='', activeCaseId=null, lang='el', lastQuick=null;
let resultBoxId='result', duplicateBoxId='duplicatebox', runErrorId='runerror';
const cardInputs={};
let toasts=[];
function showToast(m){toasts.push(m)}
function clearToasts(){toasts=[]}
function clearAllStaleResults(){clearStaleResults()}
function clearStaleResults(except=''){['result','social_result','darkweb_result'].forEach(id=>{if(id!==except)byId[id].innerHTML='';});}
function clearRunMessages(){['runerror','social_error','darkweb_error'].forEach(id=>byId[id].textContent='');
 ['duplicatebox','social_duplicatebox','darkweb_duplicatebox'].forEach(id=>byId[id].innerHTML='');}
function closeAllMenus(){} function closeSettings(){} function openAccordion(){}
function loadDashboard(){} function loadRecent(){} function renderSocialPlatforms(){}
function detectTypeJS(){return 'email'}
function renderInvestigation(inv){return 'RESULT:'+inv.target}
function bindInvestigationActions(){}
function scanProfile(){return 'full'} function saveDraft(){}
async function loadInvestigations(){} function loadGraph(){} function loadTimeline(){}
function loadCases(){} function loadPivots(){}
function scrollToResult(){}
let apiImpl=null;
async function api(path,opts){return apiImpl(path,opts)}
eval(extract('const RESULT_ROUTES', 'let confirmResolve').replace('const RESULT_ROUTES','var RESULT_ROUTES').replace('let activeRun','var activeRun').replace('let runGeneration','var runGeneration').replace('let runAbort','var runAbort'));
eval(extract('const APP_VIEWS', 'const OVERLAY_IDS').replace('const APP_VIEWS','var APP_VIEWS').replace('let currentView = "home";',''));
eval(extract('function showRunProgress(ctx)', '/* v2.19.0 autosave'));
const tick=()=>new Promise(r=>setTimeout(r,0));
function deferred(){let resolve,reject;const promise=new Promise((res,rej)=>{resolve=res;reject=rej});return{promise,resolve,reject}}
(async()=>{
  /* QA001 reported path: Dark Web -> New Investigation (home nav) -> search. */
  currentView='darkweb'; byId.target.value='demo@example.com';
  let d=deferred(); apiImpl=()=>d.promise;
  let p=runInvestigation(false,beginRun('darkweb'));
  showView('home'); check('pending darkweb aborted on view switch', activeRun===null);
  d.resolve({target:'stale-darkweb'}); await p; await tick();
  check('late darkweb response paints nowhere', !byId.darkweb_result.innerHTML.includes('stale') && !byId.result.innerHTML.includes('stale'));
  byId.target.value='example.com'; apiImpl=async()=>({target:'example.com'});
  await runInvestigation(false);
  check('new investigation renders #result', byId.result.innerHTML==='RESULT:example.com');
  check('new investigation not hidden darkweb', !byId.darkweb_result.innerHTML.includes('example.com'));

  /* Repeated transitions + pending social/quick cannot overwrite. */
  for (const view of ['social','darkweb','home','social','home']) showView(view);
  check('repeated transitions reset legacy route home', resultBoxId==='result' && currentView==='home');
  showView('social'); byId.target.value='demo-user'; d=deferred(); apiImpl=()=>d.promise;
  p=runInvestigation(false,beginRun('social')); showView('home');
  d.resolve({target:'stale-social'}); await p;
  check('late social response paints nowhere', !byId.social_result.innerHTML.includes('stale') && !byId.result.innerHTML.includes('stale'));
  heroMode='quick'; byId.target.value='example.org'; d=deferred(); apiImpl=()=>d.promise;
  p=runQuick(); showView('darkweb'); d.resolve({target:'stale-quick',type:'domain',result:{}}); await p;
  check('late quick response paints nowhere', !byId.result.innerHTML.includes('stale'));
  showView('home'); apiImpl=async()=>({target:'quick.example',type:'domain',result:{}});
  await runQuick('quick.example','domain');
  check('quick renders #result', byId.result.innerHTML==='RESULT:quick.example');
  heroMode='investigate';

  /* QA002 empty/whitespace: no API call, localized inline error. */
  let calls=0; apiImpl=async()=>{calls++; return {target:'x'}};
  byId.target.value='   '; await runInvestigation(false);
  check('whitespace home no api + error', calls===0 && byId.runerror.textContent==='need_target');
  byId.target.value=''; heroMode='quick'; await runQuick();
  check('empty quick no api + error', calls===0 && byId.runerror.textContent==='need_target');
  heroMode='investigate'; byId.target.value=' valid.example ';
  apiImpl=async(path,opts)=>{calls++; check('valid trimmed payload', JSON.parse(opts.body).target==='valid.example'); return {target:'valid.example'}};
  await runInvestigation(false);
  check('valid input still works', byId.result.innerHTML==='RESULT:valid.example');
  console.log(failures ? `FAILURES ${failures}` : 'ALL PASS');
  process.exit(failures?1:0);
})().catch(e=>{console.error(e);process.exit(3)});
"""


class Qa23118Tests(unittest.TestCase):
    def test_version_and_js_wiring(self):
        self.assertEqual(VERSION, "2.31.24")
        for token in ("const RESULT_ROUTES", "function beginRun", "function isCurrentRun",
                      "function invalidateRun", "normalizeApiError(data, res.status)",
                      "validateRunTarget(ctx, value)"):
            self.assertIn(token, JS)
        self.assertNotIn("new Error(data.detail", JS)
        self.assertNotIn("$(resultBoxId).innerHTML = renderInvestigation", JS)

    def test_node_routing_and_error_normalization(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("node not available")
        proc = subprocess.run(
            [node, "-e", NODE_SCRIPT, str(ROOT / "static/app.js")],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=30)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("ALL PASS", proc.stdout)

    def test_target_validation_models(self):
        for model in (main.InvestigateIn, main.QuickIn, main.QuickSaveIn):
            for bad in ("", "   ", "\t\n"):
                with self.assertRaises(ValidationError):
                    model(target=bad)
            self.assertEqual(model(target="  example.com ").target, "example.com")
            with self.assertRaises(ValidationError):
                model(target=123)

    def test_provider_status_classification(self):
        req = httpx.Request("GET", "https://example.test")
        cases = [
            (httpx.ReadTimeout("t", request=req), "timeout"),
            (httpx.ConnectError("c", request=req), "unavailable"),
            (httpx.HTTPStatusError("404", request=req,
                                   response=httpx.Response(404, request=req)), "no-result"),
            (httpx.HTTPStatusError("503", request=req,
                                   response=httpx.Response(503, request=req)), "unavailable"),
            (ValueError("bad json"), "failed"),
        ]
        for exc, expected in cases:
            self.assertEqual(lookups._provider_error_status(exc), expected)
        self.assertEqual(lookups._aggregate_provider_status(["skipped", "skipped"]), "skipped")
        self.assertEqual(lookups._aggregate_provider_status(["no-result", "timeout"]), "timeout")
        self.assertEqual(lookups._aggregate_provider_status(["no-result", "success"]), "success")

    def test_dns_provider_statuses(self):
        async def run_case(module_allowed, doh):
            with patch.object(lookups.modules, "allowed", return_value=module_allowed), \
                 patch.object(lookups, "dns", None), \
                 patch.object(lookups, "_get_json", new=doh):
                return await lookups.dns_records_provider_status("example.com", "A")
        self.assertEqual(asyncio.run(run_case(False, AsyncMock())), ([], "skipped"))
        self.assertEqual(asyncio.run(run_case(True, AsyncMock(return_value={"Status": 3}))),
                         ([], "no-result"))
        self.assertEqual(asyncio.run(run_case(True, AsyncMock(return_value={"Status": 2}))),
                         ([], "unavailable"))
        records, status = asyncio.run(run_case(True, AsyncMock(return_value={
            "Status": 0, "Answer": [{"data": "192.0.2.1"}]})))
        self.assertEqual((records, status), (["192.0.2.1"], "success"))
        req = httpx.Request("GET", "https://dns.google")
        _records, status = asyncio.run(run_case(
            True, AsyncMock(side_effect=httpx.ReadTimeout("t", request=req))))
        self.assertEqual(status, "timeout")

    def test_source_status_explicit_no_duplicates(self):
        result = {
            "sources": ["DNS", "RDAP (rdap.org)"],
            "caveats": [],
            "sections": [],
            "provider_status": [
                {"name": "DNS", "status": "timeout", "module": "dns"},
                {"name": "RDAP (rdap.org)", "status": "no-result", "module": "rdap"},
            ],
        }
        out = lookups._source_status(result)
        self.assertEqual([(x["name"], x["status"]) for x in out],
                         [("DNS", "timeout"), ("RDAP (rdap.org)", "no-result")])

    def test_demo_isolation_tokens_preserved(self):
        # Behavioural demo isolation is covered by existing sprint suites;
        # guard the exact locks this change must not weaken.
        for token in ("demo_ephemeral", "isDemoUser()", "personal keys"):
            self.assertIn(token, JS + (ROOT / "app/main.py").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
