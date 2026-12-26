import unittest
from pathlib import Path
from app import guide
from app.paths import VERSION
ROOT=Path(__file__).resolve().parents[1]
JS=(ROOT/"static/app.js").read_text(encoding="utf-8")
HTML=(ROOT/"static/index.html").read_text(encoding="utf-8")
MAIN=(ROOT/"app/main.py").read_text(encoding="utf-8")
class Sprint317Tests(unittest.TestCase):
 def test_preview_data_url_csp(self):
  self.assertIn("img-src 'self' data:",MAIN); self.assertNotIn("img-src 'self' data: blob:",MAIN)
  self.assertIn("reader.readAsDataURL(file)",JS)
  self.assertIn('canvas.toDataURL("image/png")',JS)
  self.assertIn('url.startsWith("data:image/")',JS)
  self.assertNotIn("URL.createObjectURL(file)",JS)
  self.assertIn("await img.decode()",JS); self.assertIn("img.classList.remove(\"hidden\")",JS)
 def test_one_demo_banner(self):
  self.assertNotIn("demo-api-banner",JS)
  self.assertIn('qn.classList.add("hidden")',JS)
  self.assertIn('capLock.classList.add("hidden")',JS)
  self.assertIn('inv.demo_ephemeral ? "" : `<div class="quick-banner">',JS)
  self.assertNotIn('$("banner").classList.add("hidden");\n  $("settingsview")',JS)
 def test_settings_restores_result_context(self):
  self.assertIn("settingsReturnState = { view: currentView, scrollY: window.scrollY }",JS)
  self.assertIn("showView(state.view, { scroll: false, keepResults: true })",JS)
  self.assertIn("window.scrollTo({ top: state.scrollY || 0 })",JS)
  self.assertNotIn('showView("home", { focus: "target" })',JS)
 def test_settings_back_wiring(self):
  self.assertIn('$("settingsback").onclick = () => closeSettings(true, true);',JS)
  self.assertIn("closeSettings(false, true);",JS)
 def test_sample_preview_before_analysis(self):
  self.assertLess(JS.index('await rphotoPreview(file, canvas.toDataURL'),JS.index("if (runAnalysis) await runImageAnalysis()"))
 def test_version(self):
  self.assertEqual(VERSION,"2.31.22"); self.assertIn("app.js?v=2.31.22",HTML)
  self.assertIn("## 2.31.22",(ROOT/"CHANGELOG.md").read_text(encoding="utf-8"))
  self.assertIn("## 2.31.6",(ROOT/"CHANGELOG.md").read_text(encoding="utf-8"))
  for lang in ("el","en"): self.assertIn("v2.31.22",str(guide.guide_view(lang)))
if __name__=="__main__": unittest.main()
