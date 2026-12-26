import pathlib, unittest
from app import i18n
ROOT=pathlib.Path(__file__).resolve().parent.parent
class PublicDefaultLangTests(unittest.TestCase):
    def test_english_first_run_el_available(self):
        js=(ROOT/'static/app.js').read_text(encoding='utf-8')
        html=(ROOT/'static/index.html').read_text(encoding='utf-8')
        self.assertIn('let lang = "en";',js)
        self.assertIn('savedLang === "el"',js)  # saved Greek choice still wins
        self.assertIn('<html lang="en">',html)
        self.assertIn('<option value="el">EL</option>',html)
        self.assertEqual(i18n.DEFAULT_LANG,'en')
        self.assertEqual(i18n.normalize_lang('el'),'el')
        self.assertEqual(i18n.normalize_lang(''),'en')
if __name__=='__main__': unittest.main()
