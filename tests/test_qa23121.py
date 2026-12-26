"""QA RUN 02 (QA-005..QA-008) + workflow remediation, v2.31.24."""
import asyncio
import pathlib
import shutil
import subprocess
import unittest
from unittest.mock import patch

import httpx

from app import i18n, keyed_sources, lookups, provider_status, reports
from app.paths import VERSION

ROOT = pathlib.Path(__file__).resolve().parent.parent
JS = (ROOT / "static/app.js").read_text(encoding="utf-8")
WF = (ROOT / ".github/workflows/build-local.yml").read_text(encoding="utf-8")

NODE_SCRIPT = r"""
const fs=require('fs'); const src=fs.readFileSync(process.argv[1],'utf8');
function extract(a,b){const i=src.indexOf(a),j=src.indexOf(b,i);
  if(i<0||j<0){console.error('missing',a);process.exit(2)}return src.slice(i,j)}
let failures=0; const check=(n,c)=>{console.log((c?'PASS ':'FAIL ')+n);if(!c)failures++};
let lang='el'; let me={version:'2.31.24'};
const STR={el:{sum_title:'Σύνοψη',sum_target:'Στόχος',sum_type:'Τύπος',sum_time:'Χρόνος (UTC)',
 sum_findings:'Κύρια ευρήματα',sum_details:'Λεπτομέρειες',sum_sources:'Κατάσταση πηγών',
 sum_caveats:'Επιφυλάξεις',sum_version:'Έκδοση',sum_demo:'DEMO',sum_redacted:'Ανωνυμοποιημένη',
 src_success:'επιτυχία',src_authentication_error:'σφάλμα κλειδιού',copied:'Αντιγράφηκε ✓',
 copy_failed:'Απέτυχε',copy_summary:'Αντιγραφή σύνοψης',quick_copy:'Αντιγραφή'},
 en:{sum_title:'Summary',sum_target:'Target',sum_type:'Type',sum_time:'Time (UTC)',
 sum_findings:'Main findings',sum_details:'Details',sum_sources:'Source statuses',
 sum_caveats:'Caveats',sum_version:'Version',sum_demo:'DEMO',sum_redacted:'Redacted',
 src_success:'success',src_authentication_error:'key error',copied:'Copied ✓',
 copy_failed:'Copy failed',copy_summary:'Copy summary',quick_copy:'Copy'}};
const t=k=>(STR[lang]&&STR[lang][k])||k;
let toast=''; const showToast=x=>{toast=x};
let clipboardText=null, clipboardFails=false, promptText=null;
Object.defineProperty(globalThis,'navigator',{configurable:true,value:{clipboard:{writeText:async x=>{
  await new Promise(r=>setTimeout(r,5));
  if(clipboardFails) throw new Error('denied'); clipboardText=x;}}}});
global.prompt=(a,b)=>{promptText=b};
const I18N=STR; const typeLabel=x=>x; eval(extract('function parseUtcDate','function applyStaticI18n'));
eval(extract('const EXPORT_PROTECTIONS','function manualFieldLabel'));
eval(extract('function sourceCounters','function parseUtcDate'));
eval(extract('function displayResult','function renderInvestigation'));
const inv={target:'example.com',type:'domain',created_at:'2026-12-26 10:00:00',
 demo_ephemeral:true,ephemeral:true,
 result:{target:'example.com',type:'domain',summary:'A: 104.20.23.154 · NS: 2',
  sections:[{title:'DNS',items:[{label:'MX',value:'Καμία — null MX'},
   {label:'DNSKEY',value:'256'},{label:'API key',value:'SECRET-SHOULD-NOT-COPY'}]}],
  source_status:[{name:'DNS',status:'success'},
   {name:'Pulsedive',status:'authentication-error',http_status:401}],
  caveats:['Ένδειξη, όχι απόδειξη.']},
 result_i18n:{el:null,en:{target:'example.com',type:'domain',
  summary:'A: 104.20.23.154 · NS: 2',
  sections:[{title:'DNS',items:[{label:'MX',value:'None — null MX'}]}],
  source_status:[{name:'Pulsedive',status:'authentication-error',http_status:401}],
  caveats:['Indication, not proof.']}}};
inv.result_i18n.el=inv.result;
const el=buildInvestigationSummary(inv);
check('target present',el.includes('Στόχος: example.com'));
check('findings present',el.includes('A: 104.20.23.154'));
check('kv separator',el.includes('- MX: Καμία — null MX')&&!el.includes('MXΚαμία'));
check('auth status',el.includes('Pulsedive: σφάλμα κλειδιού (HTTP 401)'));
check('demo+version+utc',el.includes('DEMO')&&el.includes('2.31.24')&&el.includes('UTC'));
check('no secret',!el.includes('SECRET-SHOULD-NOT-COPY'));
lang='en';
const en=buildInvestigationSummary(inv);
check('english variant',en.includes('Target: example.com')&&en.includes('None — null MX'));
const red=buildInvestigationSummary(
 {target:'a@example.com',type:'email',result:{summary:'a@example.com',sections:[]}},
 {redacted:true});
check('redacted masks email',!red.includes('a@example.com')&&red.includes('[email]'));
(async()=>{
  const btn={textContent:'Αντιγραφή σύνοψης'};
  lang='el';
  const pending=copyWithFeedback(btn,'hello','copy_summary');
  check('no success before completion',btn.textContent!=='Αντιγράφηκε ✓');
  await pending;
  check('copied after completion',btn.textContent==='Αντιγράφηκε ✓'&&clipboardText==='hello');
  await copyWithFeedback(btn,'again','copy_summary');  // repeated click resets timer
  check('repeated copied',btn.textContent==='Αντιγράφηκε ✓');
  await new Promise(r=>setTimeout(r,2150));
  check('label restored ~2s',btn.textContent==='Αντιγραφή σύνοψης');
  clipboardFails=true;
  await copyWithFeedback(btn,'fallback','copy_summary');
  check('failure feedback',btn.textContent==='Απέτυχε'&&promptText==='fallback');
  console.log(failures?`FAILURES ${failures}`:'ALL PASS');
  process.exit(failures?1:0);
})();
"""


class ProviderStatusTests(unittest.TestCase):
    def test_classification_evidence(self):
        c = provider_status.classify_http_status
        self.assertEqual(c(401), "authentication-error")
        self.assertEqual(c(429), "quota-exceeded")
        self.assertEqual(c(402), "quota-exceeded")
        self.assertEqual(c(422, "insufficient credits"), "quota-exceeded")
        self.assertEqual(c(422, "bad input"), "failed")
        self.assertEqual(c(403, "quota exceeded"), "quota-exceeded")
        self.assertEqual(c(403, "invalid api key"), "authentication-error")
        self.assertEqual(c(403, "forbidden"), "failed")  # not blindly auth
        self.assertEqual(c(404), "no-result")
        self.assertEqual(c(408), "timeout")
        self.assertEqual(c(503), "unavailable")
        self.assertEqual(provider_status.classify_exception(
            httpx.ConnectTimeout("t")), "timeout")
        self.assertEqual(provider_status.classify_exception(
            httpx.ConnectError("x")), "unavailable")

    def test_pulsedive_401_badge_not_nonresponse(self):
        result = {
            "sources": ["Pulsedive API"],
            "caveats": [],
            "sections": [{"title": "Φήμη (Pulsedive)", "items": [
                {"label": "Pulsedive", "status": "unknown",
                 "provider_status": "authentication-error", "http_status": 401,
                 "value": "Άγνωστο — το API key απορρίφθηκε (HTTP 401)"}]}],
        }
        statuses = lookups._source_status(result)
        self.assertEqual(len(statuses), 1)
        self.assertEqual(statuses[0]["status"], "authentication-error")
        self.assertEqual(statuses[0]["http_status"], 401)

    def test_legacy_item_text_401(self):
        result = {"sources": [], "caveats": [], "sections": [
            {"title": "x", "items": [{"label": "Pulsedive", "status": "unknown",
             "value": "Άγνωστο — το API key απορρίφθηκε (HTTP 401)"}]}]}
        self.assertEqual(lookups._source_status(result)[0]["status"],
                         "authentication-error")

    def test_keyed_unknown_carries_status(self):
        item = keyed_sources._unknown("Pulsedive", 401)
        self.assertEqual(item["provider_status"], "authentication-error")
        self.assertEqual(keyed_sources._unknown("X", 429)["provider_status"],
                         "quota-exceeded")
        self.assertEqual(keyed_sources._unknown("X", 403, body="forbidden")
                         ["provider_status"], "failed")

    def test_export_source_status_lines(self):
        inv = {"result": {"source_status": [
            {"name": "Pulsedive", "status": "authentication-error",
             "http_status": 401}]}}
        lines = reports._source_status_lines(inv, "en")
        self.assertIn("key/authentication error (HTTP 401)", lines[1])


class LanguageVariantTests(unittest.TestCase):
    def test_variants_both_directions_fresh(self):
        result = {"target": "example.com", "type": "domain",
                  "summary": "A: 1.2.3.4", "lang": "el",
                  "sections": [{"title": "DNS εγγραφές", "items": [
                      {"label": "MX εγγραφές", "value": "Καμία"}], "links": []}],
                  "caveats": [], "sources": ["DNS"],
                  "source_status": [{"name": "DNS", "status": "success"}]}
        variants = i18n.result_variants(result)
        self.assertEqual(set(variants), {"el", "en"})
        self.assertEqual(variants["el"]["sections"][0]["title"], "DNS εγγραφές")
        self.assertNotEqual(variants["en"]["sections"][0]["title"], "DNS εγγραφές")
        self.assertEqual(variants["en"]["target"], "example.com")

    def test_stored_en_no_fake_reverse(self):
        variants = i18n.result_variants(
            {"target": "x", "type": "domain", "summary": "s", "lang": "en",
             "sections": [], "caveats": [], "sources": []})
        self.assertEqual(set(variants), {"en"})

    def test_js_wiring(self):
        self.assertEqual(VERSION, "2.31.24")
        for tok in ("function rerenderResultsForLang()",
                    "function buildInvestigationSummary(inv",
                    "async function copyWithFeedback(btn",
                    "renderedInvestigations.set(container.id",
                    "src_authentication_error", "src_quota_exceeded"):
            self.assertIn(tok, JS)
        # No DOM-text clipboard extraction remains for summaries.
        self.assertNotIn('container.querySelectorAll("table tr")', JS)

    def test_workflow_dynamic_archive(self):
        # v2.31.23 BUILD-004: dynamic naming in shared release_tools.
        rt = (ROOT / "tools/release_tools.py").read_text(encoding="utf-8")
        self.assertIn("OSINT-Investigator-v{version}-{key}", rt)
        self.assertIn("tools/release_tools.py preflight", WF)
        self.assertNotIn("OSINT-Investigator-v2.31.24-", WF)

    def test_node_clipboard_and_copy_feedback(self):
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
