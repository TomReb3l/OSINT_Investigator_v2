"""FIX-18 regression tests: punctuation next to an identifier hid it.

«server fe80::1: down», «IP 203.0.113.45.» and coordinates at the end of a
sentence left strict exports unmasked. Synthetic data, offline."""
import io
import unittest

from pypdf import PdfReader

from app import redaction, reports

IPV6 = ("::1", "fe80::1", "fe80::", "2001:db8::", "dead::",
        "2001:db8::8a2e:370", "::ffff:192.0.2.1",
        "2001:0db8:0000:0000:0000:ff00:0042:8329")
CONTEXTS = ("x {} y", "x {}: y", "x {}:: y", "x {}. y", "x {}, y",
            "x {}; y", "x:{} y", "x :{} y", "x={}", "({})", "x [{}]:443",
            "x {}...", "x {}/64", "x {}%eth0")
OTHERS = {"ip": "203.0.113.45", "coordinates": "37.98381, 23.72754",
          "email": "jane.roe@example.com", "phone": "+30 6912345678",
          "iban": "GR1601101250000000012300695", "plate": "ABC1234",
          "mac": "aa:bb:cc:dd:ee:ff"}
# must stay as they are
NOT_ADDRESSES = ("12:30:45", "at 10:00:00:", "2026-12-27T10:11:12+00:00",
                 "ratio 1:2:3", "note:::", "std:::", "x ::: y",
                 "version 1.2.3.4.5", "10.5.3", "chapter 3.14.",
                 "12:30:45.123", "a1:b2:c3", "5.1.2.3.4")


class TrailingPunctuation(unittest.TestCase):
    def assert_hidden(self, category, value, text):
        for level in ("partial", "strict"):
            redactor = redaction.Redactor(level)
            with self.subTest((level, text)):
                self.assertIn(category, redactor.find_residuals(text))
                out = redactor.redact_text(text)
                self.assertNotIn(value, out)
                self.assertEqual(redactor.find_residuals(out), [], out)

    def test_ipv6_next_to_punctuation(self):
        for address in IPV6:
            for context in CONTEXTS:
                self.assert_hidden("ip", address, context.format(address))
        self.assert_hidden("ip", IPV6[-1], f"x {IPV6[-1]}:8080 y")

    def test_other_identifiers_at_the_end_of_a_sentence(self):
        for category, value in OTHERS.items():
            for context in ("x {}. y", "x {}: y", "x {}...", "x {}, y"):
                self.assert_hidden(category, value, context.format(value))

    def test_surrounding_punctuation_is_kept(self):
        redactor = redaction.Redactor("strict")
        self.assertEqual(redactor.redact_text("server fe80::1: down"),
                         "server [ip removed]: down")
        self.assertEqual(redactor.redact_text("IP 203.0.113.45."),
                         "IP [ip removed].")

    def test_no_new_false_positives(self):
        redactor = redaction.Redactor("strict")
        for text in NOT_ADDRESSES:
            with self.subTest(text):
                self.assertEqual(redactor.find_residuals(text), [])
                self.assertEqual(redactor.redact_text(text), text)

    def test_pdf_keeps_masks_and_still_strips_bold(self):
        self.assertEqual(reports._pdf_clean("a **bold** fe80:**** 2001:****"),
                         "a bold fe80:**** 2001:****")

    def test_reported_note_in_every_report_format(self):
        case = {"id": 1, "title": "Synthetic", "status": "ανοικτή",
                "created_at": "2026-12-27T10:00:00+00:00"}
        note = {"body": "server fe80::1: down, peer 2001:db8::8a2e:370: up. "
                        "Seen at 203.0.113.45.", "title": "Findings:",
                "created_at": case["created_at"]}
        for render in (reports.report_txt, reports.report_html,
                       reports.report_json, reports.report_pdf):
            for level in ("partial", "strict"):
                with self.subTest((render.__name__, level)):
                    out = render(case, [], [note], [], [], protection=level)
                    if isinstance(out, bytes):
                        out = "".join(p.extract_text() for p in
                                      PdfReader(io.BytesIO(out)).pages)
                    for value in ("fe80::1", "2001:db8::8a2e:370",
                                  "203.0.113.45"):
                        self.assertNotIn(value, out)


if __name__ == "__main__":
    unittest.main()
