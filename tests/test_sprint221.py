"""v2.22.1 clean home: investigation only, rest in dedicated sections."""
import unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parent.parent
JS=(ROOT/"static/app.js").read_text(encoding="utf-8")
HTML=(ROOT/"static/index.html").read_text(encoding="utf-8")
CSS=(ROOT/"static/styles.css").read_text(encoding="utf-8")
VIEWS=["home","cases","recent","activity","tools"]
class TestCleanHome(unittest.TestCase):
 def test_nav_both(self):
  for v in VIEWS: self.assertEqual(HTML.count(f'data-view-btn="{v}"'),2,v)
  self.assertIn('data-view="home"',HTML); self.assertIn('class="mainnav"',HTML)
  self.assertIn('class="bottomnav"',HTML)
 def test_home_only_hero_css(self):
  self.assertIn('main[data-view="home"] aside',CSS)
  self.assertIn('main[data-view="home"] .content>:not(#section-new)',CSS)
 def test_sections_css(self):
  for needle in ['main[data-view="cases"] aside>section:not(#section-cases)',
   'main[data-view="recent"] aside>section:not(#section-search):not(#section-recent)',
   'main[data-view="activity"] .content>:not(#section-dashboard)',
   'main[data-view="tools"] aside>section:not(#section-export)',
   'main[data-view="tools"] .content>:not(#section-capture)',
   '.bottomnav{grid-template-columns:repeat(6,1fr)}']:
   self.assertIn(needle,CSS)
 def test_showview_closes_menus(self):
  body=JS[JS.index('function showView('):JS.index('btn.onclick = () => showView')]
  self.assertIn('closeAllMenus()',body); self.assertIn('app.dataset.view = name',body)
  self.assertIn('loadDashboard()',body); self.assertIn('loadRecent()',body)
 def test_routing(self):
  self.assertIn('showView("home", { scroll: false, keepResults: true });\n  if (window.matchMedia',JS) # result -> home
  self.assertIn('if (opts.view !== false) showView("cases"',JS)
  self.assertIn('activateCaseTab(saved, false, { view: false })',JS) # initial stays home
  self.assertIn('showView("tools", { scroll: false });',JS)
 def test_i18n_and_version(self):
  for k in ('nav_home','nav_activity','nav_tools','activity_intro'):
   self.assertEqual(JS.count(f'    {k}:'),2,k)
  from app.paths import VERSION
  self.assertEqual(VERSION,"2.31.24")
  self.assertIn("Version 2.31.24",(ROOT/"README.md").read_text(encoding="utf-8"))
  self.assertIn("## 2.31.24",(ROOT/"CHANGELOG.md").read_text(encoding="utf-8"))
  wf=(ROOT/".github/workflows/build-local.yml").read_text(encoding="utf-8")
  self.assertIn("tools/release_tools.py preflight", wf)  # BUILD-004 shared naming
  self.assertIn("tools/release_tools.py smoke", wf)  # BUILD-002 strict smoke
if __name__=="__main__": unittest.main()
