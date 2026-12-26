"""v2.31.16 full OSINT safety guide EL/EN for non-technical investigators."""
import unittest
from pathlib import Path
from app import guide
from app.paths import VERSION
ROOT=Path(__file__).resolve().parent.parent
class SafetyGuideTests(unittest.TestCase):
    def test_version_and_placement(self):
        self.assertEqual(VERSION,"2.31.16")
        for lang in ("el","en"):
            ids=[s["id"] for s in guide.guide_view(lang)["sections"]]
            self.assertEqual(ids[:4],["welcome","limits","osint-safety","first-steps"])
    def test_parity_and_topics(self):
        views={l:guide.guide_view(l) for l in ("el","en")}
        self.assertEqual([s["id"] for s in views["el"]["sections"]],
                         [s["id"] for s in views["en"]["sections"]])
        for lang,terms in {
          "el":["ουδέτερο email","browser profile","2FA","ψεύτικη ταυτότητα","VPN","EXIF","malware" if False else "κακόβουλο","Screenshots","Reverse image","Dark web","Crypto","Συσχέτιση ≠ ταυτότητα","false positives","SHA-256","chain of custody","GDPR","retention","ΠΡΙΝ","ΚΑΤΑ","ΜΕΤΑ","εκτεθείς"],
          "en":["neutral e-mail","browser profile","2FA","false identity","VPN","EXIF","malicious","Screenshots","Reverse image","Dark web","Crypto","Correlation ≠ identity","false positives","SHA-256","chain of custody","GDPR","retention","BEFORE","DURING","AFTER","exposed"]}.items():
            sec=[s for s in views[lang]["sections"] if s["id"]=="osint-safety"][0]
            text=str(sec)
            for term in terms: self.assertIn(term,text,(lang,term))
        el=[s for s in views["el"]["sections"] if s["id"]=="osint-safety"][0]
        en=[s for s in views["en"]["sections"] if s["id"]=="osint-safety"][0]
        self.assertEqual([b["type"] for b in el["blocks"]],[b["type"] for b in en["blocks"]])
    def test_first_steps_and_whats_new(self):
        self.assertIn("ουδέτερος λογαριασμός έρευνας",str(guide.guide_view("el")))
        self.assertIn("neutral research account",str(guide.guide_view("en")))
        self.assertIn("v2.31.16",str(guide.guide_view("el")))
        self.assertIn("## 2.31.16",(ROOT/"CHANGELOG.md").read_text(encoding="utf-8"))
        self.assertIn("Version 2.31.16",(ROOT/"README.md").read_text(encoding="utf-8"))
if __name__=="__main__": unittest.main()
