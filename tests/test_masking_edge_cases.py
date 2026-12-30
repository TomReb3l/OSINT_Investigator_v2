"""Masking edge cases found by review and on the demo server. Synthetic data.

* a bracketed IPv6 host in a URL recursed until the export failed;
* identifiers glued to "_" (file names, slugs) were not recognised;
* the username «id» blocked the export through the link «…user?id=i***».
"""
import unittest
from pathlib import Path

from app import redaction
from app.paths import VERSION

MODES = ("partial", "strict")


def redact(record: dict, mode: str) -> dict:
    """Redact and validate; raises when the export would be blocked."""
    return redaction.redact_value(record, mode)[0]


class BracketedIPv6(unittest.TestCase):
    URLS = ("http://[2001:db8::1]/a", "https://[2001:db8::1]:8443/x?q=1",
            "http://[::1]/", "http://user:pw@[2001:db8::2]/")

    def test_masked_in_url_fields_and_in_text(self):
        for mode in MODES:
            for url in self.URLS:
                out = redact({"url": url, "note": f"see {url} ok"}, mode)
                for value in out.values():
                    self.assertNotIn("db8::", value, (mode, url))
                    self.assertNotIn("::1", value, (mode, url))
                    self.assertNotIn("pw@", value, (mode, url))
                self.assertTrue(out["note"].startswith("see http"))
                self.assertTrue(out["note"].endswith(" ok"))

    def test_malformed_urls_return(self):
        for mode in MODES:
            for url in ("http://[zz/a", "http:///path", "http://host:abc/"):
                redact({"url": url, "note": url}, mode)


class GluedToUnderscore(unittest.TestCase):
    CASES = {
        "afm_EL090000045_x": "090000045",
        "v_1HGCM82633A004352_": "1HGCM82633A004352",
        "w_0x52908400098527886E0F7030069857D2E4169EE7_z": "8527886E0F70",
        "btc_1BoatSLRHtKNngkdXEeobR76b53LETtpyT_": "tKNngkdXEeob",
        "mac_00:1A:2B:3C:4D:5E_x": "3C:4D:5E",
        "car_GR:ABC1234_x": "ABC1234",
    }

    def test_identifiers_are_masked_and_the_validator_sees_them(self):
        for mode in MODES:
            for text, secret in self.CASES.items():
                self.assertTrue(
                    redaction.Redactor(mode).find_residuals(text), text)
                self.assertNotIn(secret, redact({"note": text}, mode)["note"],
                                 (mode, text))


class UsernameThatIsAParameterName(unittest.TestCase):
    def record(self, url: str) -> dict:
        return {"type": "username", "target": "id", "url": url}

    def test_link_parameter_does_not_block_the_export(self):
        url = "https://news.ycombinator.com/user?id=id"
        for mode in MODES:
            self.assertNotIn("=id", redact(self.record(url), mode)["url"])

    def test_the_value_itself_is_still_caught(self):
        for mode in MODES:
            redactor = redaction.Redactor(mode, known_usernames=["id"])
            self.assertIn("username", redactor.find_residuals("user?id=id"))


class MacBundleVersion(unittest.TestCase):
    def test_spec_takes_the_version_from_the_application(self):
        spec = Path("osint-investigator.spec").read_text(encoding="utf-8")
        self.assertIn('"CFBundleShortVersionString": VERSION', spec)
        self.assertRegex(VERSION, r"^\d+\.\d+\.\d+$")


if __name__ == "__main__":
    unittest.main()
