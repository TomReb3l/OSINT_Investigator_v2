"""Bilingual EL/EN tests (Sprint 3).

Stored evidence keeps its production language; only new results, report
chrome and UI strings are translated. Greek is the default everywhere.
"""
import asyncio
import re
import unittest
from pathlib import Path
from unittest import mock

from app import i18n, lookups, reports

GREEK = re.compile(r"[Ͱ-Ͽ]")
# Greek source names that may legitimately remain in EN output.
ALLOWED = ("ΓΕΜΗ", "Διαύγεια")


def assert_no_greek(testcase, text, where=""):
    cleaned = text
    for allowed in ALLOWED:
        cleaned = cleaned.replace(allowed, "")
    testcase.assertIsNone(
        GREEK.search(cleaned), f"Greek left in EN {where}: {text!r}")


def result_texts(result):
    yield "summary", result.get("summary", "")
    for section in result.get("sections", []):
        yield "section title", section.get("title", "")
        for item in section.get("items", []):
            yield "item label", item.get("label", "")
            if isinstance(item.get("value"), str):
                yield "item value", item["value"]
        for link in section.get("links", []):
            yield "link label", link.get("label", "")
    for caveat in result.get("caveats", []):
        yield "caveat", caveat
    for source in result.get("sources", []):
        yield "source", source


class LookupLanguageTests(unittest.TestCase):
    def test_iban_en_has_no_greek_and_records_lang(self):
        result = asyncio.run(lookups.investigate(
            "GR16 0110 1250 0000 0001 2300 695", "iban", lang="en"))
        self.assertEqual(result["lang"], "en")
        for where, text in result_texts(result):
            assert_no_greek(self, text, where)

    def test_phone_en_has_no_greek(self):
        result = asyncio.run(lookups.investigate(
            "+30 6971234567", "phone", lang="en"))
        self.assertEqual(result["lang"], "en")
        for where, text in result_texts(result):
            assert_no_greek(self, text, where)

    def test_default_language_is_greek_unchanged(self):
        result = asyncio.run(lookups.investigate(
            "GR16 0110 1250 0000 0001 2300 695", "iban"))
        self.assertEqual(result["lang"], "el")
        self.assertTrue(GREEK.search(result["summary"]))

    def test_other_types_translate_via_pipeline(self):
        # Realistic Greek chrome for the network-backed types, fed through
        # the same investigate() pipeline with the source mocked out.
        greek_result = {
            "target": "example.com", "type": "domain",
            "summary": "2 πιθανά/βρέθηκαν προφίλ σε 27 πλατφόρμες",
            "sections": [{
                "title": "DNS εγγραφές",
                "items": [{"label": "Χώρα", "value": "Ελλάδα"},
                          {"label": "Κατάσταση", "value": "Βρέθηκε"}],
                "links": [{"label": "ΓΕΜΗ — Δημοσιότητα εταιρειών",
                           "url": "https://example.com/"}],
            }],
            "caveats": ["Τα στοιχεία RDAP μπορεί να είναι περιορισμένα "
                        "λόγω GDPR/privacy υπηρεσιών καταχωρητή."],
            "sources": ["crt.sh (πιστοποιητικά)"],
            "entities": [{"type": "domain", "value": "example.com"}],
        }

        async def fake_lookup(target):
            return greek_result

        for type_ in ("username", "email", "domain", "ip", "url", "wallet"):
            with mock.patch.dict(lookups.LOOKUP_FUNCS, {type_: fake_lookup}):
                result = asyncio.run(
                    lookups.investigate("example.com", type_, lang="en"))
            self.assertEqual(result["lang"], "en")
            for where, text in result_texts(result):
                assert_no_greek(self, text, f"{type_} {where}")

    def test_lookup_error_translated(self):
        with self.assertRaises(lookups.LookupError_) as ctx:
            asyncio.run(lookups.investigate(
                "GR1601101250000000012300696", "iban", lang="en"))
        assert_no_greek(self, str(ctx.exception), "error")


class ConfidenceTests(unittest.TestCase):
    def test_english_confidence_maps_to_canonical_greek(self):
        self.assertEqual(i18n.canonical_confidence("confirmed"), "επιβεβαιωμένο")
        self.assertEqual(i18n.canonical_confidence("probable"), "πιθανό")
        self.assertEqual(i18n.canonical_confidence("unverified"), "ανεπιβεβαίωτο")
        self.assertEqual(i18n.canonical_confidence("πιθανό"), "πιθανό")
        self.assertEqual(i18n.canonical_confidence("bogus"), "ανεπιβεβαίωτο")

    def test_display_confidence(self):
        self.assertEqual(i18n.display_confidence("πιθανό", "en"), "probable")
        self.assertEqual(i18n.display_confidence("πιθανό", "el"), "πιθανό")


def _case():
    return {"id": 1, "title": "Test case", "reference": "REF-1",
            "status": "ανοικτή", "created_at": "2026-12-18T00:00:00Z",
            "created_by": "admin", "legal_basis": "order",
            "description": "desc"}


def _greek_investigation():
    return {
        "id": 7, "type": "iban", "target": "GR16…", "confidence": "πιθανό",
        "created_at": "2026-12-18T01:00:00Z", "created_by": "admin",
        "sha256": "a" * 64, "sources": ["Επικύρωση ISO 13616 mod-97 (τοπικά)"],
        "result": {
            "target": "GR16…", "type": "iban", "lang": "el",
            "summary": "IBAN GR · Εθνική Τράπεζα της Ελλάδος · …0695",
            "sections": [{"title": "Ανάλυση IBAN (τοπική επικύρωση)", "items": [
                {"label": "Χώρα", "value": "Ελλάδα (GR)"}],
                "links": []}],
            "caveats": ["Ο κωδικός τράπεζας δείχνει το ίδρυμα έκδοσης του IBAN· λόγω συγχωνεύσεων η τρέχουσα επωνυμία μπορεί να διαφέρει."],
            "sources": ["Επικύρωση ISO 13616 mod-97 (τοπικά)"],
            "entities": [],
        },
    }


class ReportLanguageTests(unittest.TestCase):
    def test_report_en_chrome_english_stored_result_unchanged(self):
        # FIX-01: an English report shows an English *display copy* of a
        # Greek-stored result; the stored record itself is never modified.
        stored = _greek_investigation()
        txt = reports.report_txt(_case(), [stored], [], [], lang="en")
        self.assertEqual(stored["result"]["summary"],
                         "IBAN GR · Εθνική Τράπεζα της Ελλάδος · …0695")
        # Chrome + methodology in English...
        self.assertIn("CASE REPORT", txt)
        self.assertIn("METHODOLOGY", txt)
        self.assertIn("Confidence: probable", txt)
        assert_no_greek(self, txt.split("INVESTIGATIONS")[0], "report header")
        # ...and the Greek-stored findings are shown in English.
        self.assertIn(i18n.translate_text(stored["result"]["summary"], "en"), txt)
        assert_no_greek(self, txt.split("INVESTIGATIONS")[1].split("METHODOLOGY")[0], "findings")
        self.assertIn("stored", txt.lower())

    def test_report_el_default_unchanged(self):
        txt = reports.report_txt(_case(), [_greek_investigation()], [], [])
        self.assertIn("ΑΝΑΦΟΡΑ ΥΠΟΘΕΣΗΣ", txt)
        self.assertIn("ΜΕΘΟΔΟΛΟΓΙΑ", txt)

    def test_report_html_en_lang_attr(self):
        html = reports.report_html(_case(), [], [], [], lang="en")
        self.assertIn('<html lang="en">', html)
        self.assertIn("Case report", html)


class FrontendDictionaryTests(unittest.TestCase):
    def test_data_i18n_keys_exist_in_both_languages(self):
        root = Path(__file__).resolve().parent.parent
        index = (root / "static" / "index.html").read_text(encoding="utf-8")
        app_js = (root / "static" / "app.js").read_text(encoding="utf-8")
        used = set(re.findall(r'data-i18n(?:-placeholder|-title)?="([^"]+)"', index))
        self.assertTrue(used, "no data-i18n keys found in index.html")
        # Keys defined in each language block of the I18N dictionary.
        blocks = {}
        for lang in ("el", "en"):
            m = re.search(rf"\b{lang}:\s*\{{(.*?)\n  \}}", app_js, re.DOTALL)
            self.assertIsNotNone(m, f"I18N.{lang} block not found")
            blocks[lang] = set(re.findall(r"^\s*([A-Za-z0-9_]+):", m.group(1),
                                          re.MULTILINE))
        self.assertEqual(blocks["el"], blocks["en"],
                         "EL/EN dictionaries must have identical keys")
        missing = used - blocks["el"]
        self.assertFalse(missing, f"data-i18n keys missing from dictionary: {missing}")


if __name__ == "__main__":
    unittest.main()
