"""Technology hints and tracker ids read from a page's HTML."""
import unittest

from app import i18n, web_fingerprint as fp

PAGE = """<html><head>
<meta content="WordPress 6.4" name="generator">
<script src="https://example.org/wp-includes/js/a.js"></script>
<link href="/wp-content/themes/x/style.css" rel="stylesheet">
<script async src="https://www.googletagmanager.com/gtag/js?id=G-AB12CD34EF"></script>
<script>gtag('config','G-AB12CD34EF'); var t='GTM-K1L2M3'; ga('UA-12345678-1')</script>
</head><body>We love Shopify and /_next/static/ paths.</body></html>"""


class Fingerprint(unittest.TestCase):
    def test_generator_and_loaded_assets(self):
        self.assertEqual(fp.technology_hints(PAGE),
                         ["generator: WordPress 6.4", "WordPress"])

    def test_each_tracker_id_once(self):
        self.assertEqual(fp.tracker_ids(PAGE),
                         ["G-AB12CD34EF", "GTM-K1L2M3", "UA-12345678-1"])

    def test_words_that_only_look_like_ids(self):
        self.assertEqual(fp.tracker_ids("G-STREAMING MEGA-GTM-ABCDE1 X-UA-1"),
                         [])

    def test_empty_or_broken_pages(self):
        for text in ("", None, "<meta name=generator", "<script src=>"):
            self.assertEqual(fp.technology_hints(text), [])
            self.assertEqual(fp.tracker_ids(text), [])

    def test_english_labels(self):
        for label in ("Ενδείξεις τεχνολογίας (HTML)",
                      "Αναγνωριστικά analytics/tag manager"):
            self.assertTrue(i18n.translate_text(label, "en").isascii(), label)


if __name__ == "__main__":
    unittest.main()
