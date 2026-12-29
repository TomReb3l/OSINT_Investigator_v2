"""FIX-20: a crt.sh record id and an HTTP header date blocked JSON/ZIP exports.
Synthetic data."""
import json
import unittest

from app import reports
from app.redaction import Redactor

CRT = 29653203136
DATE = "Sun, 27 Dec 2026 17:57:24 GMT"
CASE = {"id": 1, "title": "fix20"}
INVESTIGATIONS = [{"id": 1, "type": "domain", "target": "example.net", "result": {
    "sections": [{"items": [{
        "label": "crt.sh", "value": f"crt.sh #{CRT} serial 0ffb",
        "url": f"https://crt.sh/?id={CRT}",
        "references": [{"id": CRT, "url": f"https://crt.sh/?id={CRT}"}]}]}]}}]
EVIDENCE = [{"id": 1, "url": "https://example.net/", "headers": {
    "date": DATE, "set-cookie": "a=1; expires=Thu, 01-Jan-1970 00:00:01 GMT"}}]


class FalsePositives(unittest.TestCase):
    def export(self, mode):
        return json.loads(reports.report_json(
            CASE, INVESTIGATIONS, [], [], EVIDENCE, lang="en", protection=mode))

    def test_json_exports(self):
        for mode in ("partial", "strict"):
            data = self.export(mode)
            text = json.dumps(data)
            self.assertNotIn(str(CRT), text, mode)  # as in the other formats
            self.assertEqual(data["web_evidence"][0]["headers"]["date"], DATE)
            item = data["investigations"][0]["result"]["sections"][0]["items"][0]
            self.assertIsInstance(item["references"][0]["id"], str)
            self.assertEqual(data["investigations"][0]["id"], 1)
        self.assertIn(str(CRT), json.dumps(self.export("standard")))

    def test_header_dates_are_left_alone(self):
        for mode in ("partial", "strict"):
            r = Redactor(mode)
            self.assertEqual(r.redact_text(DATE), DATE)
            self.assertEqual(r.find_residuals(DATE), [])

    def test_real_identifiers_still_detected(self):
        for mode in ("partial", "strict"):
            r = Redactor(mode)
            for text, category in (
                    ("29653203136", "phone"), ("6912345678", "phone"),
                    ("ABC 2026", "plate"), ("DEC-2026", "plate"),
                    ("seen Dec 2026 17:57:24", "plate"),
                    (f"{DATE} plate ABC1234", "plate"),
                    (f"{DATE} call 6912345678", "phone")):
                self.assertIn(category, r.find_residuals(text), (mode, text))
                self.assertNotEqual(r.redact_text(text), text, (mode, text))


if __name__ == "__main__":
    unittest.main()
