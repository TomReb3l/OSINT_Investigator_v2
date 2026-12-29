"""FIX-27: short label hints match whole words only. Synthetic data."""
import unittest

from app.redaction import _label_category, redact_value

UNRELATED = ("IPQualityScore", "IPQualityScore — line type",
             "AbstractAPI — VoIP", "Modules skipped", "AbuseIPDB — ISP",
             "RIPEstat", "Network flags (ip-api)", "ipwho.is",
             "TLS — protocol/cipher", "Gravatar", "Gravatar — profile",
             "Ένδειξη κινδύνου subdomain takeover", "Saving", "Syntax",
             "Private note")
REAL = (("IP", "ip"), ("IP address", "ip"), ("Διεύθυνση IP", "ip"),
        ("IPv4", "ip"), ("IPv6", "ip"), ("IPs", "ip"),
        ("Server IP (A record)", "ip"), ("ip_address", "ip"),
        ("VIN", "vin"), ("IBAN (formatted)", "iban"), ("IBANs", "iban"),
        ("VAT number", "taxid"), ("Tax ID", "taxid"), ("TaxID", "taxid"),
        ("ΑΦΜ/ΓΕΜΗ", "taxid"), ("Κιν.", "phone"), ("Κινητό", "phone"),
        ("Αριθμός κινητού", "phone"), ("Mobile", "phone"))


def rows(label, value, level):
    out, _ = redact_value({"items": [{"label": label, "value": value}]}, level)
    return out["items"][0]["value"]


class LabelHints(unittest.TestCase):
    def test_unrelated_labels_keep_their_value(self):
        for label in UNRELATED:
            self.assertIsNone(_label_category(label), label)
            for level in ("partial", "strict"):
                self.assertEqual(rows(label, "no match found", level),
                                 "no match found", (label, level))

    def test_real_labels_are_still_recognised(self):
        for label, category in REAL:
            self.assertEqual(_label_category(label), category, label)

    def test_ip_values_are_masked_in_any_row(self):
        for label in UNRELATED + ("IP",):
            for value, partial in (("192.0.2.44", "192.0.*.*"),
                                   ("2001:db8::44", "2001:****")):
                self.assertEqual(rows(label, value, "partial"), partial, label)
                self.assertEqual(rows(label, value, "strict"),
                                 "[ip removed]", label)


if __name__ == "__main__":
    unittest.main()
