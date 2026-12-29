"""FIX-03 (option 2) regression tests: masked search links are omitted.

Root cause of the false positive: a partial PDF of a Greek IBAN whose last
four digits start with 0 carried search links such as
``...query=GR16%20**%20%20**%200695``; the PDF text layer puts the next
row ("11888 - directory") right after it and the (unchanged) phone check
read ``00695`` + ``11888`` as an international phone number, blocking the
export (HTTP 422). Such links search for a masked string and cannot work,
so partial/strict exports now omit search links whose query/fragment was
masked. The redaction validator, standard exports and stored data are not
touched."""
import io
import json
import os
import re
import tempfile
import unittest
import zipfile
from unittest import mock
from urllib.parse import urlsplit

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="osint-fix03b-"))
os.environ.setdefault("AUTH_ENABLED", "true")
os.environ.setdefault("MONITORING_SCHEDULER", "false")

import httpx  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from pypdf import PdfReader  # noqa: E402

from app import auth, db, main, redaction, reports  # noqa: E402

ENDINGS = ("0695", "0000", "0123", "0001")
MASK_ARTIFACTS = ("**", "%2A%2A", "[removed]", "[redacted]", "redacted")


def make_iban(country, bban):
    digits = "".join(str(int(ch, 36)) for ch in bban + country + "00")
    return f"{country}{98 - int(digits) % 97:02d}{bban}"


def afm(first8):
    weights = [256, 128, 64, 32, 16, 8, 4, 2]
    total = sum(int(d) * w for d, w in zip(first8, weights))
    return first8 + str((total % 11) % 10)


IBANS = [make_iban("GR", "0110125" + "000000000123" + end) for end in ENDINGS]
OTHER_TARGETS = (
    [("taxid", afm(f8)) for f8 in ("12345678", "01234567", "00123456")]
    + [("plate", p) for p in ("ΥΖΑ-1234", "ΥΖΑ0695", "ΑΒΡ 0001")]
    + [("phone", p) for p in ("+30 210 1230695", "6971230000", "2101230001")]
    + [("person", "Γιάννης Παπαδόπουλος"), ("company", "Demo Training Ltd"),
       ("vin", "WVWZZZ1JZXW000001"),
       ("wallet", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"),
       ("email", "jane.doe0695@example.gr"), ("username", "jdoe_gr_0001"),
       ("domain", "example.gr"), ("url", "https://example.gr/p?id=0695")]
)


async def _offline(self, request, *args, **kwargs):
    raise httpx.ConnectError("offline (test)", request=request)


def pdf_text(data):
    return "\n".join(p.extract_text() for p in PdfReader(io.BytesIO(data)).pages)


def section_links(result):
    return [link for s in result.get("sections", []) for link in s.get("links", [])]


class MaskedSearchLinks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        env = mock.patch.dict(os.environ, {
            "DATA_DIR": tempfile.mkdtemp(prefix="osint-fix03b-")})
        env.start()
        cls.addClassCleanup(env.stop)
        patcher = mock.patch.object(httpx.AsyncClient, "send", _offline)
        patcher.start()
        cls.addClassCleanup(patcher.stop)
        db.init_db()
        auth.create_user("f3badmin", "f3badmin-password-123", "admin")
        cls.client = TestClient(main.app)
        cls.client.__enter__()
        cls.addClassCleanup(cls.client.__exit__, None, None, None)
        assert cls.client.post("/api/auth/login", json={
            "username": "f3badmin",
            "password": "f3badmin-password-123"}).status_code == 200
        cls.iban_case = cls.client.post(
            "/api/cases", json={"title": "fix03b iban case"}).json()["id"]
        cls.iban_ids = {iban: cls.investigate(iban, cls.iban_case)
                        for iban in IBANS}
        cls.other_case = cls.client.post(
            "/api/cases", json={"title": "fix03b other case"}).json()["id"]
        cls.other_ids = [(t, v, cls.investigate(v, cls.other_case))
                         for t, v in OTHER_TARGETS]

    @classmethod
    def investigate(cls, target, case_id):
        main._rate.clear()
        r = cls.client.post("/api/investigate", json={
            "target": target, "case_id": case_id, "force": True, "lang": "en"})
        assert r.status_code == 200, (target, r.text)
        return r.json()["id"]

    def get(self, url):
        main._rate.clear()
        return self.client.get(url)

    def export(self, inv_id, fmt, protection):
        return self.get(f"/api/investigations/{inv_id}/export?format={fmt}"
                        f"&lang=en&protection={protection}")

    def case_report(self, case_id, fmt, protection):
        return self.get(f"/api/cases/{case_id}/report?format={fmt}"
                        f"&lang=en&protection={protection}")

    # ---- the reported false positive, every format and level
    def test_synthetic_greek_ibans_export_in_every_format_and_level(self):
        self.assertEqual({i[-4:] for i in IBANS}, set(ENDINGS))
        for iban, inv_id in self.iban_ids.items():
            for protection in ("standard", "partial", "strict"):
                for fmt in ("pdf", "html", "txt", "json"):
                    r = self.export(inv_id, fmt, protection)
                    self.assertEqual(r.status_code, 200,
                                     (iban[-4:], protection, fmt, r.text[:120]))

    def test_case_reports_with_greek_ibans_export(self):
        for protection in ("standard", "partial", "strict"):
            for fmt in ("pdf", "html", "txt", "json"):
                r = self.case_report(self.iban_case, fmt, protection)
                self.assertEqual(r.status_code, 200, (protection, fmt, r.text[:120]))

    def test_case_zip_with_greek_ibans_builds_without_errors(self):
        # partial: masked reports incl. report.pdf; strict: masked dossier +
        # manifest only (documented behaviour of the endpoint).
        expected = {"partial": "report.pdf", "strict": "dossier.html"}
        for protection, name in expected.items():
            r = self.get(f"/api/cases/{self.iban_case}/export.zip"
                         f"?lang=en&protection={protection}")
            self.assertEqual(r.status_code, 200, (protection, r.text[:120]))
            names = zipfile.ZipFile(io.BytesIO(r.content)).namelist()
            self.assertIn(name, names, protection)
            self.assertNotIn("report-pdf-error.txt", names, protection)

    def test_the_original_failure_is_gone_for_each_ending(self):
        for iban, inv_id in self.iban_ids.items():
            r = self.export(inv_id, "pdf", "partial")
            self.assertEqual(r.status_code, 200, iban[-4:])
            self.assertTrue(r.content.startswith(b"%PDF"))

    # ---- what protected exports no longer contain
    def test_no_masked_query_link_remains_in_protected_outputs(self):
        for iban, inv_id in self.iban_ids.items():
            for protection in ("partial", "strict"):
                data = self.export(inv_id, "json", protection).json()
                links = [lk for inv in data["investigations"]
                         for lk in section_links(inv["result"])]
                self.assertTrue(links, "non-search links stay")
                for link in links:
                    tail = urlsplit(link["url"]).query + urlsplit(link["url"]).fragment
                    for artifact in MASK_ARTIFACTS:
                        self.assertNotIn(artifact, tail, (protection, link["url"]))
                self.assertNotIn(iban, json.dumps(data))

    def test_masked_identifier_never_appears_inside_a_url_in_pdf_html_txt(self):
        iban = IBANS[0]
        inv_id = self.iban_ids[iban]
        for protection in ("partial", "strict"):
            for fmt in ("pdf", "html", "txt"):
                r = self.export(inv_id, fmt, protection)
                text = pdf_text(r.content) if fmt == "pdf" else r.text
                self.assertNotIn(iban, text)
                self.assertNotIn("%2A%2A", text.upper())
                self.assertIsNone(re.search(r"(query|q)=[^ \n]*\*\*", text),
                                  (protection, fmt))

    # ---- standard exports and stored data are untouched
    def test_standard_export_keeps_every_link_with_the_full_identifier(self):
        iban = IBANS[0]
        inv_id = self.iban_ids[iban]
        stored = self.get(f"/api/investigations/{inv_id}").json()["result"]
        std = self.export(inv_id, "json", "standard").json()
        std_links = section_links(std["investigations"][0]["result"])
        self.assertEqual(len(std_links), len(section_links(stored)))
        self.assertTrue(any(iban in lk["url"] for lk in std_links))
        part = self.export(inv_id, "json", "partial").json()
        self.assertLess(len(section_links(part["investigations"][0]["result"])),
                        len(std_links))

    def test_stored_investigation_is_unchanged_by_protected_exports(self):
        inv_id = self.iban_ids[IBANS[1]]
        before = self.get(f"/api/investigations/{inv_id}").json()
        for protection in ("partial", "strict"):
            for fmt in ("pdf", "html", "txt", "json"):
                self.export(inv_id, fmt, protection)
        after = self.get(f"/api/investigations/{inv_id}").json()
        self.assertEqual(before["result"], after["result"])
        self.assertEqual(before["sha256"], after["sha256"])
        self.assertEqual(db.canonical_hash(after["result"]), after["sha256"])
        self.assertTrue(any(IBANS[1] in lk["url"]
                            for lk in section_links(after["result"])))

    # ---- the validator was NOT changed
    def test_validator_still_flags_the_exact_text_that_used_to_block(self):
        text = ("https://diavgeia.gov.gr/search?query=GR16%20**%20%20**%200695\n"
                "11888 — directory https://www.11888.gr/search/?query=x")
        for mode in ("partial", "strict"):
            self.assertIn("phone", redaction.Redactor(mode).find_residuals(text))

    def test_validator_still_blocks_a_real_phone_number(self):
        for mode in ("partial", "strict"):
            with self.assertRaises(redaction.RedactionValidationError):
                redaction.Redactor(mode).validate(
                    "Contact +30 210 1234567 for details")

    # ---- other target types with Greek search links: same false positive?
    def test_other_target_types_export_protected_pdfs(self):
        types = {t for t, _, _ in self.other_ids}
        self.assertTrue({"taxid", "plate", "phone", "person", "company",
                         "vin", "wallet", "email", "username", "domain",
                         "url"} <= types)
        for typ, value, inv_id in self.other_ids:
            for protection in ("partial", "strict"):
                r = self.export(inv_id, "pdf", protection)
                self.assertEqual(r.status_code, 200, (typ, value, protection,
                                                      r.text[:120]))

    def test_case_report_with_all_other_types_exports(self):
        for protection in ("partial", "strict"):
            for fmt in ("pdf", "html", "txt", "json"):
                r = self.case_report(self.other_case, fmt, protection)
                self.assertEqual(r.status_code, 200, (protection, fmt, r.text[:120]))

    def test_links_not_touched_by_masking_are_kept(self):
        # domain example.gr: nothing in a query is masked -> nothing omitted
        inv_id = next(i for t, v, i in self.other_ids if t == "domain")
        stored = self.get(f"/api/investigations/{inv_id}").json()["result"]
        for protection in ("partial", "strict"):
            data = self.export(inv_id, "json", protection).json()
            kept = section_links(data["investigations"][0]["result"])
            red = redaction.Redactor(protection)
            expected = [lk for lk in section_links(stored)
                        if urlsplit(lk["url"])[3:] == urlsplit(red.redact_url(lk["url"]))[3:]]
            self.assertEqual(len(kept), len(expected), protection)

    def test_profile_links_with_masked_path_only_are_kept(self):
        inv_id = next(i for t, v, i in self.other_ids if t == "username")
        stored = self.get(f"/api/investigations/{inv_id}").json()["result"]
        red = redaction.Redactor("partial", known_usernames=["jdoe_gr_0001"])
        expected = [lk for lk in section_links(stored)
                    if urlsplit(lk["url"])[3:] == urlsplit(red.redact_url(lk["url"]))[3:]]
        data = self.export(inv_id, "json", "partial").json()
        kept = section_links(data["investigations"][0]["result"])
        self.assertEqual(len(kept), len(expected))
        self.assertTrue(expected)


class HelperUnitTests(unittest.TestCase):
    def inv(self, sections):
        return {"result": {"sections": sections}}

    def test_query_masked_detection(self):
        q = reports._query_masked
        self.assertTrue(q("https://x.gr/s?q=GR16%200695", "https://x.gr/s?q=GR16%20**"))
        self.assertTrue(q("https://x.gr/#/search?q=abc", "https://x.gr/#/search?q=a**"))
        self.assertFalse(q("https://x.gr/u/jdoe", "https://x.gr/u/j***"))  # path only
        self.assertFalse(q("https://x.gr/?q=a", "https://x.gr/?q=a"))
        self.assertFalse(q(None, "x"))
        self.assertFalse(q("x", None))

    def test_only_links_with_masked_query_are_dropped_and_input_is_kept(self):
        orig = [self.inv([{"title": "A", "items": [{"label": "i", "value": "v"}],
                           "links": [{"label": "s", "url": "https://x.gr/?q=SECRET"},
                                     {"label": "p", "url": "https://x.gr/u/SECRET"},
                                     {"label": "k", "url": "https://x.gr/?q=ok"}]}])]
        red = [self.inv([{"title": "A", "items": [{"label": "i", "value": "v"}],
                          "links": [{"label": "s", "url": "https://x.gr/?q=S**"},
                                    {"label": "p", "url": "https://x.gr/u/S**"},
                                    {"label": "k", "url": "https://x.gr/?q=ok"}]}])]
        snapshot = json.dumps(orig), json.dumps(red)
        out = reports._omit_masked_search_links(orig, red)
        urls = [lk["url"] for lk in out[0]["result"]["sections"][0]["links"]]
        self.assertEqual(urls, ["https://x.gr/u/S**", "https://x.gr/?q=ok"])
        self.assertEqual((json.dumps(orig), json.dumps(red)), snapshot)

    def test_section_left_empty_is_dropped_but_content_sections_stay(self):
        link = lambda q: {"label": "s", "url": f"https://x.gr/?q={q}"}
        orig = [self.inv([{"title": "OnlyLinks", "links": [link("SECRET")]},
                          {"title": "WithItems", "items": [{"label": "a", "value": "b"}],
                           "links": [link("SECRET")]},
                          {"title": "Dark", "kind": "darkweb", "warning": "w",
                           "links": [link("SECRET")]},
                          {"title": "NoLinks", "items": []}])]
        red = [self.inv([{"title": "OnlyLinks", "links": [link("S**")]},
                         {"title": "WithItems", "items": [{"label": "a", "value": "b"}],
                          "links": [link("S**")]},
                         {"title": "Dark", "kind": "darkweb", "warning": "w",
                          "links": [link("S**")]},
                         {"title": "NoLinks", "items": []}])]
        titles = [s["title"] for s in
                  reports._omit_masked_search_links(orig, red)[0]["result"]["sections"]]
        self.assertEqual(titles, ["WithItems", "Dark", "NoLinks"])

    def test_malformed_input_is_passed_through(self):
        for bad in ([{"result": None}], [{}], [{"result": {"sections": None}}],
                    [{"result": {"sections": [{"links": "x"}, "str"]}}]):
            reports._omit_masked_search_links([{}] * len(bad), bad)

    def test_standard_mode_never_filters(self):
        inv = {"id": 1, "type": "domain", "target": "example.gr",
               "result": {"sections": [{"title": "T", "links": [
                   {"label": "l", "url": "https://x.gr/?q=example.gr"}]}]}}
        prepared = reports._prepare({}, [inv], [], [], [],
                                    protection="standard")[1]
        self.assertEqual(len(prepared[0]["result"]["sections"][0]["links"]), 1)


if __name__ == "__main__":
    unittest.main()
