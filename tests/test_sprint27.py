"""v2.27.0 tidy UX."""
import os,tempfile,unittest
from pathlib import Path
os.environ.setdefault("DATA_DIR",tempfile.mkdtemp(prefix="osint-test27-"))
os.environ.setdefault("AUTH_ENABLED","true"); os.environ["MONITORING_SCHEDULER"]="false"
from app import guide
from app.paths import VERSION
ROOT=Path(__file__).resolve().parent.parent
HTML=(ROOT/"static/index.html").read_text(encoding="utf-8")
CSS=(ROOT/"static/styles.css").read_text(encoding="utf-8")
class TidyTests(unittest.TestCase):
 def test_version_guide_docs(self):
  self.assertEqual(VERSION,"2.31.21")
  self.assertIn("v2.27.0",str(guide.guide_view("el"))); self.assertIn("v2.27.0",str(guide.guide_view("en")))
  self.assertIn("Version 2.31.21",(ROOT/"README.md").read_text(encoding="utf-8"))
  self.assertIn("## 2.31.21",(ROOT/"CHANGELOG.md").read_text(encoding="utf-8"))
  self.assertIn("Maltego",(ROOT/"docs/UX_MODELS_EL.md").read_text(encoding="utf-8"))
 def test_slim_header_grouped_nav(self):
  self.assertIn("v2.27.0 tidy UX",CSS); self.assertIn(".brand .subtitle{display:none}",CSS)
  self.assertIn(".headermore{display:none",CSS); self.assertIn(".headermore.open{display:flex}",CSS)
  self.assertIn('data-view-btn="social"',CSS); self.assertIn('data-view-btn="activity"',CSS)
 def test_one_search_first_chips_closed_details(self):
  self.assertIn(".card.hero .hero-row{order:3}",CSS); self.assertIn(".card.hero .search-cards-wrap{order:4",CSS)
  self.assertIn("overflow-x:auto",CSS); self.assertNotIn('darkweb-tor-guide" open',HTML)
  for view in ("home","cases","recent","activity","social","darkweb","tools"):
   self.assertEqual(HTML.count(f'data-view-btn="{view}"'),2,view)
if __name__=="__main__": unittest.main()
