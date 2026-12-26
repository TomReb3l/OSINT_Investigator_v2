"""v2.31.15 DEMO retest fixes."""
import asyncio, io, os, tempfile, unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch
os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="osint-test315-"))
os.environ["MONITORING_SCHEDULER"]="false"
from fastapi.testclient import TestClient
from PIL import Image
from app import auth, db, guide, keyed_sources, lookups, main
from app.paths import VERSION
ROOT=Path(__file__).resolve().parent.parent
JS=(ROOT/"static/app.js").read_text(encoding="utf-8")
HTML=(ROOT/"static/index.html").read_text(encoding="utf-8")
CSS=(ROOT/"static/styles.css").read_text(encoding="utf-8")
class Sprint315(unittest.TestCase):
    def setUp(self):
        self.old=os.environ.get("DATA_DIR"); os.environ["DATA_DIR"]=tempfile.mkdtemp(prefix="osint-s315-")
        db.init_db(); main._rate.clear()
        auth.create_user("inv315","inv-password-123","investigator")
        auth.create_user("demo315","demo-password-123","investigator",is_demo=True)
    def tearDown(self):
        if self.old is None: os.environ.pop("DATA_DIR",None)
        else: os.environ["DATA_DIR"]=self.old
    def client(self,u,p):
        c=TestClient(main.app); r=c.post("/api/auth/login",json={"username":u,"password":p}); self.assertEqual(r.status_code,200,r.text); return c
    def test_version_and_sample_photo(self):
        self.assertEqual(VERSION,"2.31.22"); self.assertIn("v2.31.22",HTML)
        for tok in ["rphoto_demo_sample","loadDemoSamplePhoto","osint-demo-sample.png","Safe sample image — no person","data-card-demo-photo"]:
            self.assertIn(tok,JS+HTML)
        # backend accepts a safe generated PNG ephemerally for demo, stores nothing
        demo=self.client("demo315","demo-password-123")
        buf=io.BytesIO(); Image.new("RGB",(64,40),(20,60,90)).save(buf,"PNG")
        r=demo.post("/api/image",files={"file":("osint-demo-sample.png",buf.getvalue(),"image/png")})
        self.assertEqual(r.status_code,200,r.text); self.assertTrue(r.json()["ephemeral"])
        with db.connect() as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) c FROM investigations").fetchone()["c"],0)
    def test_demo_capture_locked_api_ui(self):
        demo=self.client("demo315","demo-password-123")
        for path in ["/api/capture","/api/cases/1/capture"]:
            r=demo.post(path,json={"url":"https://example.com/"}); self.assertEqual(r.status_code,403,(path,r.text))
        for tok in ["demo-capture-locked","demo_capture_locked",'"captureurl", "capturenote", "runcapture"']:
            self.assertIn(tok,JS+HTML)
        self.assertIn("body.demo-user [data-capturefill]",CSS)
    def test_demo_copy_api_banner_no_empty_nav(self):
        for tok in ["demo_settings_intro","demo_image_intro","demo_file_intro","demo_settings_intro","body.demo-user main[data-view=\"tools\"] #tab-bulk","body.demo-user #section-tabs"]:
            self.assertIn(tok,JS+CSS)
        self.assertIn('class="demo-hide"',HTML)
    def test_no_double_numbering(self):
        for bad in ['>1. Γράψε','>2. Πάτα','>1. Ανάλυση','>2. Άνοιξε','"1. Enter','"1. Analyse']:
            self.assertNotIn(bad,HTML+JS)
        self.assertIn('<ol class="rphoto-steps">',HTML)
    def test_hudson_ipqs_unknown_clear(self):
        for msg in ["insufficient credits","invalid api key","rate limit exceeded","provider error"]:
            items=keyed_sources.parse_ipqs_phone({"success":False,"message":msg,"valid":False})
            self.assertEqual(items[0]["status"],"unknown",msg)
            self.assertIn("δεν είναι «δεν βρέθηκε»",items[0]["value"].lower())
        class Resp: status_code=429
        err=RuntimeError("down"); err.response=Resp()
        with patch("app.darkweb.hudsonrock_lookup",new=AsyncMock(side_effect=err)):
            result=asyncio.run(lookups.investigate("demo@example.com","darkweb",lang="el"))
        dw=[s for s in result["sections"] if s.get("kind")=="darkweb"][0]
        hud=[i for i in dw["items"] if "Hudson Rock" in i["label"]][0]
        self.assertEqual(hud["status"],"unknown"); self.assertIn("HTTP 429",hud["value"]); self.assertIn("Όχι «δεν βρέθηκε»",hud["value"])
        src=[x for x in result["source_status"] if "Hudson" in x["name"]]
        self.assertTrue(src and src[0]["status"]=="quota-exceeded",result["source_status"])
    def test_guide_whats_new(self):
        for lang in ("el","en"):
            self.assertIn("v2.31.22",str(guide.guide_view(lang)))
if __name__=="__main__": unittest.main()
