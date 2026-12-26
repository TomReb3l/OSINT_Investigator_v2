"""v2.20.1: long finding values/caveats wrap inside the card.

Regression for the server screenshot 2026-12-23: a long caveat inside a
nowrap badge squeezed the "Manual mention checks" label column to one
character per line and overflowed the Dark Web card (also seen in other
checks). Fix is general CSS for every findings section.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CSS = (ROOT / "static" / "styles.css").read_text(encoding="utf-8")


def rule(selector):
    m = re.search(re.escape(selector) + r"\s*\{([^}]*)\}", CSS)
    assert m, selector
    return m.group(1)


class LayoutWrapTests(unittest.TestCase):
    def test_badge_wraps_long_values(self):
        body = rule(".badge")
        self.assertIn("white-space: normal", body)
        self.assertIn("max-width: 100%", body)
        self.assertIn("overflow-wrap: anywhere", body)
        self.assertNotIn("white-space: nowrap", body)

    def test_report_table_fixed_layout(self):
        self.assertIn("table-layout: fixed", rule("table.report-table"))
        self.assertIn("min-width: 0", rule("td, th"))

    def test_caveats_and_darkweb_wrap(self):
        for sel in (".caveat, .seenbefore", ".darkweb-section",
                    ".darkweb-warning"):
            body = rule(sel)
            self.assertIn("overflow-wrap: anywhere", body, sel)
            self.assertIn("max-width: 100%", body, sel)

    def test_guide_table_scrolls_in_wrapper(self):
        self.assertIn("overflow-x: auto", rule(".guide-table-wrap"))
        self.assertIn("min-width: 520px", rule(".guide-table"))

    def test_dossier_html_tables_wrap(self):
        src = (ROOT / "app" / "reports.py").read_text(encoding="utf-8")
        self.assertGreaterEqual(src.count("table-layout: fixed"), 2)
        self.assertGreaterEqual(src.count("overflow-wrap: anywhere"), 2)

    def test_version_2181(self):
        from app.paths import VERSION
        self.assertEqual(VERSION, "2.31.24")
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("Version 2.31.24", readme)
        wf = (ROOT / ".github/workflows/build-local.yml").read_text(
            encoding="utf-8")
        self.assertIn("tools/release_tools.py preflight", wf)  # BUILD-004 shared naming
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertIn("## 2.31.24", changelog)


if __name__ == "__main__":
    unittest.main()


class IntelXSelectorTests(unittest.TestCase):
    def test_supported_selectors_normalised(self):
        from app import darkweb
        cases = [
            ("Demo@Example.COM", "email", "demo@example.com"),
            ("https://sub.example.com/path?q=1", "domain",
             "sub.example.com"),
            ("*.example.com", "domain", "*.example.com"),
            ("192.0.2.10", "ip", "192.0.2.10"),
            ("192.0.2.0/24", "ip", "192.0.2.0/24"),
            ("2001:db8::1", "ip", "2001:db8::1"),
            ("https://example.com/a?b=c", "url",
             "https://example.com/a?b=c"),
            ("6912345678", "phone", "+306912345678"),
            ("00306912345678", "phone", "+306912345678"),
            ("+44 20 7946 0958", "phone", "+442079460958"),
            ("0x" + "a" * 40, "wallet", "0x" + "a" * 40),
            ("GR1601101250000000012300695", "iban",
             "GR1601101250000000012300695"),
            ("aa:bb:cc:dd:ee:ff", "username", "aa:bb:cc:dd:ee:ff"),
        ]
        for target, type_, expected in cases:
            self.assertEqual(darkweb.intelx_selector(target, type_),
                             expected, target)

    def test_unsupported_get_no_intelx_link(self):
        from app import darkweb
        for target, type_ in [
                ("Γιώργος Παπαδόπουλος", "person"),
                ("someuser", "username"),
                ("Demo Training Ltd", "company"),
                ("ABC1234", "plate"), ("123456789", "taxid"),
                ("a" * 64, "hash"), ("not a domain", "domain"),
                ("example", "domain"), ("999.1.1.1", "ip"),
                ("12345", "phone"), ("ltc1qexamplewallet", "wallet")]:
            self.assertIsNone(darkweb.intelx_selector(target, type_),
                              target)
            links = darkweb.manual_links(target, type_, "en")
            self.assertFalse(any("intelx" in l["url"] for l in links),
                             target)

    def test_suggested_selector_from_findings(self):
        from app import darkweb
        links = darkweb.manual_links(
            "Demo Training Ltd", "company", "en",
            candidates=[{"type": "domain", "value": "example.com"}])
        intelx = [l for l in links if "intelx" in l["url"]]
        self.assertEqual(len(intelx), 1)
        self.assertIn("s=example.com", intelx[0]["url"])
        self.assertIn("suggested selector", intelx[0]["label"])
