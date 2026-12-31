"""v1.0.0 live-retest + ARGOS-QA-004 regression tests."""
import asyncio
import pathlib
import shutil
import subprocess
import unittest
from unittest.mock import AsyncMock, MagicMock, patch

import httpx

from app import lookups
from app.paths import VERSION

ROOT = pathlib.Path(__file__).resolve().parent.parent
JS = (ROOT / "static/app.js").read_text(encoding="utf-8")
HTML = (ROOT / "static/index.html").read_text(encoding="utf-8")

NODE_SCRIPT = r"""
const fs=require('fs'); const src=fs.readFileSync(process.argv[process.argv.length-1],'utf8');
function extract(a,b){const i=src.indexOf(a),j=src.indexOf(b,i);if(i<0||j<0){console.error('missing',a);process.exit(2)}return src.slice(i,j)}
let failures=0; const check=(n,c)=>{console.log((c?'PASS ':'FAIL ')+n);if(!c)failures++};
class El{constructor(id){this.id=id;this.disabled=false;this.textContent='';this.attrs={}}
 setAttribute(k,v){this.attrs[k]=v} removeAttribute(k){delete this.attrs[k]}}
const byId={}; ['run','social_run','darkweb_run'].forEach(id=>byId[id]=new El(id));
const $=id=>byId[id]||null;
const t=k=>k; let heroMode='investigate', currentView='home';
let resultBoxId,duplicateBoxId,runErrorId;
eval(extract('const RESULT_ROUTES','let confirmResolve')
 .replace('const RESULT_ROUTES','var RESULT_ROUTES')
 .replace('let activeRun','var activeRun').replace('let runGeneration','var runGeneration')
 .replace('let runAbort','var runAbort'));
const idle=()=>['run','social_run','darkweb_run'].every(id=>!byId[id].disabled&&byId[id].attrs['aria-busy']==='false');
const busyOnly=(id)=>byId[id].disabled&&byId[id].attrs['aria-busy']==='true'
  &&['run','social_run','darkweb_run'].filter(x=>x!==id).every(x=>byId[x].disabled&&byId[x].attrs['aria-busy']==='false');
// 1 normal home completion
let ctx=beginRun('home'); check('1 home busy central',busyOnly('run')&&byId.run.textContent==='run_in_progress');
check('1 settle restores',settleRunButtons(ctx)&&idle()&&byId.run.textContent==='run_btn');
// 2 social completion
currentView='social'; ctx=beginRun('social');
check('2 social busy central',busyOnly('social_run'));
settleRunButtons(ctx); check('2 social settle idle',idle()&&byId.social_run.textContent==='social_run');
// 3 darkweb invalidate (view switch/cancel path)
currentView='darkweb'; ctx=beginRun('darkweb');
check('3 darkweb busy central',busyOnly('darkweb_run'));
invalidateRun(); check('3 invalidate restores all',idle()&&byId.darkweb_run.textContent==='darkweb_run');
// 4 stale settle cannot touch newer run
currentView='home'; const old=beginRun('home'); const newer=beginRun('home');
check('4 stale settle rejected',settleRunButtons(old)===false&&busyOnly('run'));
check('4 newer settle restores',settleRunButtons(newer)&&idle());
// 5 quick mode label lifecycle
heroMode='quick'; syncRunButtons(); check('5 quick idle label',byId.run.textContent==='quick_run'&&idle());
ctx=beginRun('home'); settleRunButtons(ctx);
check('5 quick settle label',byId.run.textContent==='quick_run'&&idle());
heroMode='investigate'; syncRunButtons();
// 6 repeated transitions / invalidations stay idle, no stuck disabled
for(const view of ['social','darkweb','home']){currentView=view;beginRun(view);invalidateRun();}
check('6 repeated transitions idle',idle());
// 7 error/empty finish path + restoreRunButtons no-op while busy
ctx=beginRun('home'); restoreRunButtons();
check('7 restore no-op while busy',busyOnly('run'));
check('7 finish restores',finishRun(ctx)&&idle());
console.log(failures?`FAILURES ${failures}`:'ALL PASS'); process.exit(failures?1:0);
"""


class Qa23119Tests(unittest.TestCase):
    def test_version_and_central_lifecycle_wiring(self):
        self.assertEqual(VERSION, "1.9.10")
        for tok in ("function syncRunButtons()", "function settleRunButtons(ctx)",
                    "syncRunButtons();\n  return ctx;",
                    "imageAnalysisRunning", 'btn.setAttribute("aria-busy", mine ? "true" : "false")'):
            self.assertIn(tok, JS)
        self.assertNotIn('btn.disabled = true; btn.setAttribute("aria-disabled", "true")', JS)
        self.assertIn('<button type="button" id="runimage"', HTML)
        self.assertIn('<button type="button" id="run"', HTML)

    def test_node_button_lifecycle_7_scenarios(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("node not available")
        proc = subprocess.run([node, "-", str(ROOT / "static/app.js")], input=NODE_SCRIPT,
                              capture_output=True, text=True, encoding="utf-8",
                              errors="replace", timeout=30)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("ALL PASS", proc.stdout)

    def test_urlscan_explicit_status_consistent(self):
        async def run_case(allowed, safe_get):
            caveats = []
            with patch.object(lookups.modules, "allowed", return_value=allowed), \
                 patch.object(lookups.modules, "api_key", return_value=""), \
                 patch("app.capture.safe_get", new=safe_get):
                items, status = await lookups._urlscan_items(
                    MagicMock(), "domain:example.com", caveats)
            result = {"sources": ["urlscan.io (δημόσια αναζήτηση)"],
                      "caveats": caveats,
                      "sections": [{"title": "History", "items": items}],
                      "provider_status": [{
                          "name": "urlscan.io (δημόσια αναζήτηση)",
                          "status": status, "module": "urlscan"}]}
            badges = lookups._source_status(result)
            return items, status, badges

        resp = MagicMock(status_code=200, headers={})
        resp.raise_for_status = MagicMock()
        resp.json = MagicMock(return_value={"total": 2, "results": []})
        _i, status, badges = asyncio.run(run_case(True, AsyncMock(return_value=resp)))
        self.assertEqual(status, "success")
        self.assertEqual([(b["name"], b["status"]) for b in badges],
                         [("urlscan.io (δημόσια αναζήτηση)", "success")])

        resp.json = MagicMock(return_value={"total": 0, "results": []})
        _i, status, badges = asyncio.run(run_case(True, AsyncMock(return_value=resp)))
        self.assertEqual((status, badges[0]["status"]), ("no-result", "no-result"))

        req = httpx.Request("GET", "https://urlscan.io")
        _i, status, badges = asyncio.run(run_case(
            True, AsyncMock(side_effect=httpx.ReadTimeout("t", request=req))))
        self.assertEqual((status, badges[0]["status"]), ("timeout", "timeout"))

        _i, status, _b = asyncio.run(run_case(False, AsyncMock()))
        self.assertEqual(status, "skipped")

    def test_roblox_exact_and_id_verification(self):
        def client(post_data, get_data=None, get_status=200):
            c = MagicMock()
            pr = MagicMock(status_code=200)
            pr.json = MagicMock(return_value={"data": post_data})
            gr = MagicMock(status_code=get_status)
            gr.json = MagicMock(return_value=get_data or {})
            c.post = AsyncMock(return_value=pr)
            c.get = AsyncMock(return_value=gr)
            return c

        url = "https://www.roblox.com/search/users?keyword=kofas13"
        good = [{"requestedUsername": "kofas13", "name": "kofas13",
                 "displayName": "kofas13", "id": 10436334512}]
        out = asyncio.run(lookups._check_roblox(
            client(good, {"id": 10436334512, "name": "kofas13",
                          "displayName": "kofas13"}), url))
        self.assertEqual(out["status"], "found")
        self.assertIn("ID 10436334512", out["value"])

        # Wrong requestedUsername / duplicate exact / verify mismatch:
        # unknown and never an ID.
        cases = [
            ([{"requestedUsername": "other", "name": "kofas13", "id": 111}], None),
            (good + good, None),
            (good, {"id": 10731449593, "name": "someoneelse"}),
            ([{"requestedUsername": "kofas13", "name": "kofas13", "id": "x"}], None),
        ]
        for post_data, get_data in cases:
            out = asyncio.run(lookups._check_roblox(client(post_data, get_data), url))
            self.assertEqual(out["status"], "unknown", out)
            self.assertNotIn("ID ", out["value"])


if __name__ == "__main__":
    unittest.main()
