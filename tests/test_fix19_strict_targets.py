"""FIX-19 regression tests: strict exports remove company, hash and domain
targets everywhere. Partial also masks company names.

Synthetic data, offline."""
import asyncio
import io
import itertools
import json
import os
import shutil
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock
from urllib.parse import unquote

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="osint-fix19-"))
os.environ.setdefault("AUTH_ENABLED", "true")
os.environ.setdefault("MONITORING_SCHEDULER", "false")

import httpx  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from pypdf import PdfReader  # noqa: E402

from app import (auth, darkweb, db, entities, entity_resolution, lookups,  # noqa: E402
                 main, redaction, reports, social, source_items, extra_sources)

DOMAIN = "nineteen-target.example.org"
COMPANY = "Deutsche Telekom AG"
MD5 = "0123456789abcdef0123456789abcdef"
SHA = "19" * 32
TARGETS = (("domain", DOMAIN), ("company", COMPANY), ("company", "Siemens"), ("hash", MD5),
           ("hash", SHA), ("person", "Zoravia Kelvinar"), ("person", "Linus Tervalon"))
NEEDLES = ("zoravia", "kelvinar", "siemens", "nineteen-target", "deutsche telekom", "deutsche+telekom",
           "deutsche%20telekom", "deutsche-telekom", MD5, SHA)
VARIANTS = [
    entities.normalize_target("company", COMPANY), source_items.name_key(COMPANY),
    entity_resolution.name_key(COMPANY), entity_resolution.name_key("Linus Tervalon"),
    *darkweb.ready_queries(COMPANY, "company"),
    *darkweb.ready_queries("Linus Tervalon", "person"),
    *social.person_usernames("Linus", "Tervalon"),
    *social.username_variants("linus.tervalon"),
    *social.username_variants("deutsche.telekom"),
    "Linus T***", "Tervalon L***", "DTELEKOM", "Deutsche.T",
    *(" ".join(order) for order in itertools.permutations(COMPANY.split())),
    "Telekom Deutsche", "TelekomAGDeutsche", "AG_TELEKOM-DEUTSCHE",
    "AG%2520Telekom%2520Deutsche", "%44eutsche%20Telekom", "%4Cinus%20T***",
    "https://example.org/a/TelekomDeutsche?q=AG%20Telekom%20Deutsche",
]
NOTE = (f"Zoravia Kelvinar, Siemens. Saw {COMPANY.upper()} at www.{DOMAIN}. Hashes {MD5} and {SHA}. "
        f"Link https://{DOMAIN}/path and https://mail.{DOMAIN}/x. " + " ; ".join(VARIANTS))


async def _offline(self, request, *args, **kwargs):
    raise httpx.ConnectError("offline (test)", request=request)


def texts(name, data):
    """Every readable text of an export, ZIP members included."""
    if name.endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            for member in z.namelist():
                assert member != "report-pdf-error.txt"
                yield from texts(member, z.read(member))
    elif name.endswith(".pdf"):
        reader = PdfReader(io.BytesIO(data))
        joined = "\n".join(p.extract_text() for p in reader.pages)
        links = [str(a.get_object().get("/A", {}).get("/URI", ""))
                 for p in reader.pages for a in p.get("/Annots", [])]
        yield name, "\n".join([joined, joined.replace("\n", ""), *links,
                               str(reader.metadata)])
    else:
        yield name, data.decode("utf-8", "replace")


class StrictTargets(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        env = mock.patch.dict(os.environ, {
            "DATA_DIR": tempfile.mkdtemp(prefix="osint-fix19-")})
        env.start()
        cls.addClassCleanup(env.stop)
        patcher = mock.patch.object(httpx.AsyncClient, "send", _offline)
        patcher.start()
        cls.addClassCleanup(patcher.stop)
        main._rate.clear()
        db.init_db()
        auth.create_user("f19admin", "f19admin-password-123", "admin")
        cls.client = TestClient(main.app)
        cls.client.__enter__()
        cls.addClassCleanup(cls.client.__exit__, None, None, None)
        assert cls.client.post("/api/auth/login", json={
            "username": "f19admin",
            "password": "f19admin-password-123"}).status_code == 200
        registry_items = extra_sources.parse_gleif({"data": [{"id": "549300V9QSIG4WX4GJ96",
            "attributes": {"entity": {"legalName": {"name": "Deutsche Rückversicherung AG"},
                                      "registeredAs": "HRB 30119"}}}]})
        registry = mock.patch.object(extra_sources, "gleif_items", return_value=registry_items)
        registry.start()
        cls.addClassCleanup(registry.stop)
        cls.cid = cls.client.post("/api/cases", json={
            "title": f"Case on {COMPANY}", "description": NOTE,
            "reference": f"REF {DOMAIN}"}).json()["id"]
        cls.inv_ids = []
        for type_, target in TARGETS:
            main._rate.clear()
            r = cls.client.post("/api/investigate", json={
                "target": target, "type": type_, "case_id": cls.cid,
                "force": True})
            assert r.status_code == 200, (type_, r.text)
            cls.inv_ids.append(r.json()["id"])
        r = cls.client.post(f"/api/cases/{cls.cid}/notes",
                            json={"title": DOMAIN, "body": NOTE})
        assert r.status_code == 200, r.text
        # a map point titled after the company, as derived points are
        r = cls.client.post(f"/api/cases/{cls.cid}/map/points", json={
            "title": f"company: {COMPANY}", "note": DOMAIN,
            "lat": 37.9, "lon": 23.7})
        assert r.status_code == 200, r.text
        cls.stored = cls.snapshot()

    @classmethod
    def snapshot(cls):
        with db.connect() as conn:
            return [tuple(x) for x in conn.execute(
                "SELECT target, result_json, sha256 FROM investigations "
                "ORDER BY id")]

    def get(self, url):
        main._rate.clear()
        r = self.client.get(url)
        self.assertEqual(r.status_code, 200, (url, r.text[:200]))
        return r

    def exports(self, level, lang):
        case = f"/api/cases/{self.cid}"
        q = f"protection={level}&lang={lang}"
        for fmt in ("html", "txt", "json", "pdf"):
            yield f"case.{fmt}", self.get(f"{case}/report?format={fmt}&{q}")
            for inv in self.inv_ids:
                yield (f"single{inv}.{fmt}", self.get(
                    f"/api/investigations/{inv}/export?format={fmt}&{q}"))
        yield "dossier.html", self.get(f"{case}/report?format=dossier&{q}")
        for name, url in (("c.zip", "export.zip?"), ("s.json", "export/stix?"),
                          ("e.csv", "export/csv?"),
                          ("m.csv", "map/export?format=csv&"),
                          ("m.geojson", "map/export?format=geojson&")):
            yield name, self.get(f"{case}/{url}{q}")

    def assert_no_variants(self, text):
        for _ in range(3):
            text = unquote(text)
        self.assertNotRegex(text.casefold(), r"deutsche|telekom|tervalon|linus|rückversicherung|549300v9qsig4wx4gj96|30119")

    def test_generated_queries_present_before_redaction(self):
        raw = self.get(f"/api/cases/{self.cid}/report?format=json&protection=standard").json()
        sections = [section for inv in raw["investigations"]
                    for section in inv["result"]["sections"]]
        queries = [q for section in sections for q in section.get("ready_queries", [])]
        self.assertIn('"AG Telekom Deutsche"', queries)
        self.assertIn('"Tervalon Linus"', queries)
        self.assertIn("ltervalon", str(sections))

    def test_standalone_darkweb_fallback(self):
        for name, needle in (("Téstria Vesper Ltd", r"t[ée]stria|vesper"),
                             ("Linus Tervalon", r"linus|tervalon")):
            with mock.patch.object(lookups, "_darkweb_section", return_value=None):
                result = asyncio.run(lookups.lookup_darkweb(name))
            inv = {"id": 1, "type": "darkweb", "target": name, "result": result}
            args = ({"title": "Synthetic"}, [inv], [], [])
            self.assertRegex(reports.report_json(*args).casefold(), needle)
            for mode in ("partial", "strict"):
                out = reports.report_json(*args, protection=mode)
                self.assertNotRegex(unquote(out).casefold(), needle)

    def test_registry_context(self):
        item = {"module": "gleif", "value": "Synthetic Mutual AG · LEI 549300V9QSIG4WX4GJ96 · № HRB 30119"}
        rows = [item, {"module": "ted", "value": "2026-01-01 · Sample Buyer AG · Purchase",
                       "url": "https://ted.europa.eu/en/notice/-/detail/12345-2026"},
                {"label": "Διαύγεια — απόφαση", "value": "Decision (ΑΔΑ: ΨΑΒ-123)"},
                {"type": "taxid", "value": "DE123456789"}]
        for mode in ("partial", "strict"):
            guard = redaction.Redactor(mode)
            guard.collect_context(rows)
            for identity in ("Synthetic Mutual AG", "549300V9QSIG4WX4GJ96", "HRB 30119",
                             "12345-2026", "Sample Buyer AG", "ΨΑΒ-123", "DE123456789"):
                with self.assertRaises(redaction.RedactionValidationError):
                    guard.validate(identity)
                self.assertNotIn(identity, guard.redact_text(identity))
        standard = self.get(f"/api/cases/{self.cid}/report?format=json")
        self.assertIn("549300V9QSIG4WX4GJ96", standard.text)
        self.assertIn("HRB 30119", standard.text)

    def test_variant_validator(self):
        for mode in ("partial", "strict"):
            guard = redaction.Redactor(mode)
            guard.collect_context([{"type": kind, "target": name} for kind, name in TARGETS])
            for value in VARIANTS:
                with self.subTest(mode=mode, value=value):
                    with self.assertRaises(redaction.RedactionValidationError):
                        guard.validate({"nested": [{"arbitrary_text": value}]})
                    with self.assertRaises(redaction.RedactionValidationError):
                        reports._validate_rendered(f"<p>{value}</p>", guard)
                    self.assert_no_variants(guard.redact_text(value))

    @unittest.skipUnless(shutil.which("node"), "Node required for browser query generator")
    def test_browser_queries_in_real_reports(self):
        js = (Path(__file__).resolve().parents[1] / "static/app.js").read_text("utf-8")
        fn = js[js.index("function darkwebReadyQueries("):js.index("function renderDarkwebQueries(")]
        code = fn + """console.log(JSON.stringify([
            ...darkwebReadyQueries("Deutsche Telekom AG", "company"),
            ...darkwebReadyQueries("Linus Tervalon", "person")]))"""
        queries = json.loads(subprocess.check_output(["node", "-e", code], encoding="utf-8"))
        self.assertIn('"AG Telekom Deutsche"', queries)
        self.assertIn('"Tervalon Linus"', queries)
        # NOTE embeds the same strings in a user field outside ready_queries.
        for query in queries:
            self.assertIn(query, NOTE)
        for mode in ("partial", "strict"):
            body = self.get(f"/api/cases/{self.cid}/report?format=json&protection={mode}")
            self.assert_no_variants(body.text)

    def test_strict_exports_never_show_the_targets(self):
        for lang in ("el", "en"):
            for name, response in self.exports("strict", lang):
                for member, text in texts(name, response.content):
                    self.assert_no_variants(text)
                    low = text.lower()
                    for needle in NEEDLES:
                        with self.subTest((lang, name, member, needle)):
                            self.assertNotIn(needle, low)

    def test_partial_company_exports(self):
        for lang in ("el", "en"):
            for name, response in self.exports("partial", lang):
                for member, text in texts(name, response.content):
                    with self.subTest(lang=lang, file=name, member=member):
                        self.assert_no_variants(text)
                        self.assertNotRegex(text.lower(), r"siemens|deutsche(?:[ +_-]|%20)*telekom|zoravia|kelvinar")
                        if member == "manifest.json":
                            self.assertIn("S***", text)

    def test_detached_target_labels_in_any_order(self):
        rows = [{"details": f"company: {COMPANY}"},
                {"id": "place-42-1", "title": f"company: {COMPANY}", "note": "Seat/address"},
                {"summary": "company: Siemens"},
                {"text": "person: Zoravia Kelvinar"}]
        for order in itertools.permutations(rows):
            for mode in ("partial", "strict"):
                guard = redaction.Redactor(mode)
                raw = [{"nested": [{key: f"{COMPANY}, Siemens, Zoravia Kelvinar"
                                    for key in ("reference", "source", "reason", "body")}]}, *order]
                guard.collect_context(raw)
                masked = guard.redact_structure(raw)
                self.assertNotRegex(str(masked), "Deutsche|Siemens|Zoravia|Kelvinar")
                guard.validate(masked)
                with self.assertRaises(redaction.RedactionValidationError):
                    reports._validate_rendered("<p>Zoravia Kelvinar</p>", guard)
                for row in rows:
                    with self.assertRaises(redaction.RedactionValidationError):
                        guard.validate(row)

    def test_company_validator_and_audit_only(self):
        for source in ({"type": "company", "target": "Siemens"},
                       {"action": "investigation_run", "details": "company: Siemens"}):
            guard = redaction.Redactor("partial")
            guard.collect_context(source)
            self.assertEqual(guard.redact_text("company: Siemens"), "company: S***")
            with self.assertRaises(redaction.RedactionValidationError):
                guard.validate("company: SIEMENS")
            with self.assertRaises(redaction.RedactionValidationError):
                reports._validate_rendered("<p>Siemens</p>", guard)

    def test_partial_policy_and_stored_data_are_unchanged(self):
        report = self.get(f"/api/cases/{self.cid}/report?format=txt"
                          "&protection=partial").text
        for visible in (DOMAIN, MD5):
            self.assertIn(visible, report)
        self.get(f"/api/cases/{self.cid}/report?format=txt&protection=strict")
        self.assertEqual(self.snapshot(), self.stored)

    def test_matching_is_bounded_and_keeps_integrity_hashes(self):
        redactor = redaction.Redactor("strict")
        redactor.collect_context([{"type": "domain", "target": "example.org"},
                                  {"type": "hash", "target": SHA}])
        self.assertEqual(redactor.redact_text("notexample.org my-example.org"),
                         "notexample.org my-example.org")
        out = redactor.redact_structure({"sha256": SHA, "note": SHA})
        self.assertEqual(out, {"sha256": SHA, "note": "[hash removed]"})
        self.assertEqual(redactor.redact_url("https://www.example.org/a"),
                         "https://www.redacted/[removed]")
        partial = redaction.Redactor("partial")
        partial.collect_context({"type": "domain", "target": "example.org"})
        self.assertEqual(partial.known_targets, {})


if __name__ == "__main__":
    unittest.main()
