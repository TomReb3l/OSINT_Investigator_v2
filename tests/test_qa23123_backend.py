"""v2.31.23 backend: centralized field-aware redaction + reports.

Modes standard/partial/strict; legacy redacted=true -> strict.
Fixtures are synthetic (example.gr, documentation-style phone/IBAN).
"""
import io
import json
import os
import re
import tempfile
import unittest
import zipfile

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="osint-qa23123-"))
os.environ["MONITORING_SCHEDULER"] = "false"

from fastapi.testclient import TestClient  # noqa: E402

from app import auth, collab, db, geo_timeline, main, reports  # noqa: E402
from app.paths import VERSION  # noqa: E402
from app.redaction import (InvalidProtectionError, Redactor,  # noqa: E402
                           RedactionValidationError, mask_text,
                           redact_value, resolve_protection)

IBAN = "GR1601101250000000012300695"
IBAN_FMT = "GR16 0110 1250 0000 0001 2300 695"
EMAIL = "john.doe@example.gr"
PHONE = "6971234567"
USER = "demo-investigator"
WAYBACK_TS = "20261220120000"
SECRETS = (EMAIL, "john.doe", IBAN, IBAN_FMT, PHONE, "+30 697 123 4567",
           USER, "IYA-1234", "192.168.10.25", "2001:db8:85a3::8a2e:370:7334")


def make_case():
    return {"id": 1, "title": f"Case {EMAIL}", "reference": "REF-1",
            "status": "ανοικτή", "created_at": "2026-12-20T10:00:00Z",
            "created_by": USER, "legal_basis": "test",
            "description": f"tel {PHONE}",
            "investigator_name": "Demo Investigator",
            "investigator_unit": "Unit 1",
            "executive_summary": f"IBAN {IBAN_FMT}"}


def make_inv():
    return {"id": 2, "type": "username", "target": USER,
            "created_at": "2026-12-20 11:00:00", "created_by": USER,
            "confidence": "πιθανό", "sha256": "a" * 64, "sources": ["dns"],
            "result": {
                "summary": f"profile https://github.com/{USER} "
                           "ip 192.168.10.25",
                "sections": [{"title": "Findings", "items": [
                    {"label": "Email", "value": "john.doe%40example.gr"},
                    {"label": "IBAN", "value": IBAN_FMT},
                    {"label": "Plate", "value": "IYA-1234"},
                    {"label": "Long URL",
                     "value": "https://example.com/" + "a" * 160 + "/" + USER},
                ], "links": [
                    {"label": "archive",
                     "url": f"https://web.archive.org/web/{WAYBACK_TS}/"
                            f"https://example.com/{USER}"}]}],
                "caveats": ["call +30 697 123 4567"],
                "source_status": [{"name": "dns", "status": "success",
                                   "http_status": 200}],
                "scan": {"profile": "full", "profile_name": "Full",
                         "modules_used": [{"name": "dns"}],
                         "modules_skipped": []}}}


def make_notes():
    return [{"created_at": "2026-12-20T12:00:00Z", "author": USER,
             "body": "note john.doe [at] example [dot] gr",
             "pinned": True, "title": "t", "tags": []}]


def make_audit():
    return [{"ts": "2026-12-20T12:30:00Z", "actor": USER,
             "action": "export", "details": PHONE}]


def make_evidence():
    return [{"id": 3, "url": f"https://example.com/{USER}",
             "final_url": f"https://example.com/{USER}", "title": "t",
             "status_code": 200, "captured_at": "2026-12-20T13:00:00Z",
             "captured_by": USER, "html_sha256": "b" * 64,
             "screenshot_sha256": "", "text_sha256": "c" * 64,
             "manifest_sha256": "d" * 64, "note": "",
             "text_excerpt": EMAIL, "has_screenshot": False,
             "_screenshot_path": ""}]


class ModeResolutionTests(unittest.TestCase):
    def test_modes_and_legacy(self):
        self.assertEqual(resolve_protection(None, None), ("standard", False))
        self.assertEqual(resolve_protection(None, False), ("standard", False))
        # Legacy redacted=true is strict, and is documented as such.
        self.assertEqual(resolve_protection(None, True), ("strict", True))
        self.assertEqual(resolve_protection("partial", True),
                         ("partial", True))
        self.assertEqual(resolve_protection(" STRICT ", None),
                         ("strict", False))
        with self.assertRaises(InvalidProtectionError):
            resolve_protection("bogus", None)
        with self.assertRaises(InvalidProtectionError):
            Redactor("bogus")


class TextFixtureTests(unittest.TestCase):
    SAMPLES = [
        f"mail {EMAIL} enc john.doe%40example.gr "
        "html john.doe&#64;example.gr obf john.doe [at] example [dot] gr",
        f"iban {IBAN_FMT} / {IBAN} / GR16-0110-1250-0000-0001-2300-695",
        f"tel +30 697 123 4567 {PHONE} https://wa.me/30{PHONE}",
        f"user {USER} @demo_investigator https://github.com/{USER} "
        f"https://example.com/profile/{USER}?email=john.doe%40example.gr",
        "plate IYA-1234 GR:IYA1234 ip 192.168.10.25 "
        "v6 2001:db8:85a3::8a2e:370:7334",
        f"wayback https://web.archive.org/web/{WAYBACK_TS}/"
        f"https://example.com/profile/{USER}",
        "coords 40.640064, 22.944419 sha " + "a" * 64 + " date 2026-12-26",
        f"file {EMAIL}-passport.pdf vin 1HGCM82633A004352 tax EL123456789",
    ]

    def test_partial_masks_everything(self):
        for sample in self.SAMPLES:
            out = mask_text(sample, "partial", known_usernames={USER})
            for secret in SECRETS:
                self.assertNotIn(secret, out, sample)
            self.assertNotIn("1HGCM82633A004352", out)
            self.assertNotIn("EL123456789", out)
            self.assertNotIn("40.640064", out)
        self.assertIn("j***@example.gr", mask_text(EMAIL, "partial"))
        self.assertIn("GR16 **** **** **** 0695",
                      mask_text(IBAN_FMT, "partial"))
        self.assertIn("192.168.*.*", mask_text("192.168.10.25", "partial"))
        self.assertIn("IYA-***34", mask_text("IYA-1234", "partial"))
        self.assertIn("a" * 64, mask_text("sha " + "a" * 64, "partial"))

    def test_strict_removes_everything(self):
        for sample in self.SAMPLES:
            out = mask_text(sample, "strict", known_usernames={USER})
            for secret in SECRETS:
                self.assertNotIn(secret, out, sample)
            self.assertNotIn("@example.gr", out)
        self.assertEqual(mask_text(EMAIL, "strict"), "[email removed]")
        self.assertEqual(mask_text(IBAN, "strict"), "[iban removed]")
        self.assertIn("https://github.com/[removed]",
                      mask_text(f"https://github.com/{USER}", "strict",
                                known_usernames={USER}))

    def test_wayback_timestamp_preserved(self):
        url = (f"https://web.archive.org/web/{WAYBACK_TS}/"
               f"https://example.com/profile/{USER}")
        for mode in ("partial", "strict"):
            out = mask_text(url, mode, known_usernames={USER})
            self.assertIn(WAYBACK_TS, out, mode)
            self.assertNotIn(USER, out, mode)

    def test_standard_unchanged_and_legacy_mask_shape(self):
        self.assertEqual(mask_text(EMAIL, "standard"), EMAIL)
        # Historic mask_identifiers default shape is preserved.
        self.assertIn("@j***", reports.mask_identifiers("x @johndoe"))
        self.assertNotIn(IBAN, reports.mask_identifiers(IBAN))
        self.assertIn("…onion", reports.mask_identifiers(
            "see " + "a" * 56 + ".onion now"))


class StructureTests(unittest.TestCase):
    def data(self):
        return {
            "case": make_case(), "inv": make_inv(),
            "entities": [{"type": "iban", "value": IBAN_FMT},
                         {"type": "ip", "value": "10.0.0.9"},
                         {"type": "username", "value": USER}],
            "links": [{"source_entity": f"email:{EMAIL}",
                       "target_entity": f"username:{USER}",
                       "created_by": USER}],
            "meta": {"filename": f"{USER}-{PHONE}.png",
                     "lat": 40.640064, "lon": 22.944419,
                     "api_key": "SECRETKEY123", "sha256": "b" * 64,
                     "exif": {"serial_number": "SN12345678",
                              "gps": "40.640064, 22.944419"}},
        }

    def test_partial_field_aware(self):
        out, summary = redact_value(self.data(), "partial")
        blob = json.dumps(out)
        for secret in SECRETS + ("SECRETKEY123", "SN12345678"):
            self.assertNotIn(secret, blob)
        self.assertEqual(out["case"]["created_by"], "d***")
        self.assertEqual(out["inv"]["target"], "d***")
        self.assertEqual(out["meta"]["lat"], 40.64)
        self.assertTrue(out["meta"]["filename"].endswith(".png"))
        self.assertEqual(out["meta"]["sha256"], "b" * 64)
        self.assertEqual(summary["protection"], "partial")
        self.assertEqual(summary["investigator_handling"], "masked")
        self.assertTrue(summary["screenshots_excluded"])
        self.assertEqual(summary["validation"], "passed")
        self.assertGreater(summary["masked_fields"], 0)
        self.assertIn("email", summary["categories"])

    def test_strict_field_aware(self):
        out, summary = redact_value(self.data(), "strict")
        blob = json.dumps(out)
        for secret in SECRETS + ("SECRETKEY123", "@example.gr"):
            self.assertNotIn(secret, blob)
        self.assertEqual(out["case"]["created_by"], "[removed]")
        self.assertEqual(out["inv"]["target"], "[username removed]")
        self.assertEqual(out["meta"]["filename"], "[file removed].png")
        self.assertEqual(out["meta"]["lat"], 40.6)
        self.assertEqual(summary["investigator_handling"], "removed")

    def test_standard_keeps_values_but_never_secrets(self):
        out, summary = redact_value(self.data(), "standard")
        self.assertEqual(out["inv"]["target"], USER)
        self.assertEqual(out["meta"]["api_key"], "")
        self.assertFalse(summary["redacted"])

    def test_validation_blocks_residual(self):
        redactor = Redactor("strict", known_usernames={USER})
        with self.assertRaises(RedactionValidationError) as ctx:
            redactor.validate({"note": f"mail {EMAIL}"})
        self.assertNotIn(EMAIL, str(ctx.exception))
        # A preserved field carrying the investigator username blocks
        # the whole report instead of leaking it.
        case = make_case()
        case["reference"] = USER
        with self.assertRaises(RedactionValidationError):
            reports.report_txt(case, [make_inv()], [], [], [],
                               protection="strict")


class ReportFormatTests(unittest.TestCase):
    def render(self, fmt, mode, **kw):
        fn = {"txt": reports.report_txt, "json": reports.report_json,
              "html": reports.report_html}[fmt]
        return fn(make_case(), [make_inv()], make_notes(), make_audit(),
                  make_evidence(), lang="en", protection=mode, demo=True,
                  generated_at="2026-12-26T19:00:00Z", **kw)

    def test_all_formats_all_modes_traceability(self):
        for mode in ("standard", "partial", "strict"):
            for fmt in ("txt", "json", "html"):
                out = self.render(fmt, mode)
                self.assertIn(VERSION, out, (mode, fmt))
                self.assertIn("2026-12-20 10:00:00 UTC", out, (mode, fmt))
                self.assertIn("2026-12-26 19:00:00 UTC", out, (mode, fmt))
                self.assertIn(mode, out, (mode, fmt))
                self.assertIn("DEMO" if fmt != "json" else '"demo": true',
                              out, (mode, fmt))
                self.assertIn(WAYBACK_TS, out, (mode, fmt))
                if mode == "standard":
                    self.assertIn(USER, out, fmt)
                else:
                    for secret in SECRETS:
                        self.assertNotIn(secret, out, (mode, fmt))

    def test_json_summary_and_traceability_object(self):
        payload = json.loads(self.render("json", "partial"))
        self.assertEqual(payload["protection"], "partial")
        self.assertTrue(payload["demo"])
        self.assertEqual(payload["traceability"]["app_version"], VERSION)
        self.assertEqual(payload["traceability"]["generated_at_utc"],
                         "2026-12-26 19:00:00 UTC")
        self.assertEqual(payload["redaction"]["investigator_handling"], "masked")
        self.assertGreater(payload["redaction"]["masked_fields"], 0)
        self.assertIn("email", payload["redaction"]["categories"])

    def test_legacy_redacted_is_strict(self):
        legacy = reports.report_txt(
            make_case(), [make_inv()], make_notes(), make_audit(),
            make_evidence(), lang="en", redacted=True, demo=True,
            generated_at="2026-12-26T19:00:00Z")
        strict = self.render("txt", "strict")
        self.assertEqual(legacy, strict)
        payload = json.loads(reports.report_json(
            make_case(), [], [], [], [], redacted=True))
        self.assertEqual(payload["protection"], "strict")
        self.assertTrue(payload["redaction"]["legacy_redacted"])
        self.assertIn("redacted=true", payload["redaction"]["note"])

    def test_dossier_related_entities_and_map(self):
        for mode in ("partial", "strict"):
            out = reports.dossier_html(
                make_case(), [make_inv()], make_notes(), make_audit(),
                make_evidence(), lang="en", protection=mode, demo=True,
                entities=[{"type": "email", "value": EMAIL}],
                correlations=[{"kind": "shared",
                               "entities": [{"type": "phone",
                                             "value": PHONE}],
                               "confidence": "πιθανό",
                               "explanation_en": f"x {PHONE}",
                               "investigation_ids": [2]}],
                manual_links=[{"source_entity": f"email:{EMAIL}",
                               "relation": "x",
                               "target_entity": f"username:{USER}",
                               "confidence": "πιθανό", "note": "",
                               "created_by": USER,
                               "created_at": "2026-12-20"}],
                central=[{"type": "username", "value": USER, "degree": 1,
                          "degree_centrality": 0.5, "betweenness": 0,
                          "bridge": False}],
                map_points=[{"kind": "manual", "title": f"{USER} home",
                             "lat": 40.640064, "lon": 22.944419,
                             "place": "Thessaloniki", "note": "",
                             "created_by": USER,
                             "created_at": "2026-12-20"}])
            for secret in SECRETS:
                self.assertNotIn(secret, out, mode)
            self.assertNotIn("40.640064", out, mode)
            self.assertIn("DEMO", out, mode)
            self.assertIn(mode, out, mode)

    def test_pdf_professional(self):
        notes = make_notes() * 30  # force pagination
        for mode in ("partial", "strict"):
            pdf = reports.report_pdf(
                make_case(), [make_inv()], notes, make_audit(),
                make_evidence(), lang="en", protection=mode, demo=True,
                generated_at="2026-12-26T19:00:00Z")
            self.assertTrue(pdf.startswith(b"%PDF"))
            pages = len(re.findall(rb"/Type\s*/Page[^s]", pdf))
            self.assertGreaterEqual(pages, 2, mode)
            self.assertIn(b"/Title", pdf)
            try:
                from pypdf import PdfReader
            except ImportError:
                continue
            reader = PdfReader(io.BytesIO(pdf))
            text = "\n".join(p.extract_text() or "" for p in reader.pages)
            for secret in SECRETS:
                self.assertNotIn(secret, text, mode)
            self.assertIn("Page 1 of", text)
            self.assertIn(f"protection: {mode}", text)
            self.assertIn("DEMO", text)
            self.assertIn("Traceability", text)
            self.assertIn(WAYBACK_TS, text)
            self.assertNotIn("##", text)
            self.assertNotIn("📌", text)
            self.assertNotIn(USER, reader.metadata.title or "")


class CollabGeoTests(unittest.TestCase):
    def test_geo_modes(self):
        points = [{"id": 1, "kind": "manual", "title": f"{USER} home",
                   "note": EMAIL, "place": "Thessaloniki",
                   "lat": 40.640064, "lon": 22.944419, "approximate": False,
                   "investigation_id": 2, "entity_ref": f"username:{USER}",
                   "created_at": "2026-12-20", "created_by": USER}]
        partial = geo_timeline.points_geojson(points, protection="partial")
        self.assertEqual(partial["protection"], "partial")
        coords = partial["features"][0]["geometry"]["coordinates"]
        self.assertEqual(coords, [22.94, 40.64])
        blob = json.dumps(partial)
        self.assertNotIn(USER, blob)
        self.assertNotIn(EMAIL, blob)
        strict = geo_timeline.points_geojson(points, redacted=True)
        self.assertEqual(strict["protection"], "strict")
        self.assertEqual(
            strict["features"][0]["geometry"]["coordinates"], [22.9, 40.6])
        csv_text = geo_timeline.points_csv(points, protection="strict")
        self.assertNotIn(USER, csv_text)
        self.assertIn("strict", csv_text)


class ApiExportTests(unittest.TestCase):
    def setUp(self):
        self._old = os.environ.get("DATA_DIR")
        os.environ["DATA_DIR"] = tempfile.mkdtemp(prefix="osint-qa23123-api-")
        db.init_db()
        main._rate.clear()
        auth.create_user("admin23123", "admin-password-123", "admin")
        self.c = TestClient(main.app)
        r = self.c.post("/api/auth/login", json={
            "username": "admin23123", "password": "admin-password-123"})
        self.assertEqual(r.status_code, 200, r.text)
        case = self.c.post("/api/cases", json={
            "title": f"Case {EMAIL}", "description": f"tel {PHONE}"})
        self.assertEqual(case.status_code, 200, case.text)
        self.cid = case.json()["id"]
        result = make_inv()["result"]
        result.update({"target": USER, "type": "username"})
        with db.connect() as conn:
            cur = conn.execute(
                "INSERT INTO investigations (case_id, target, type, "
                "confidence, result_json, sources_json, sha256, "
                "created_by, created_at, normalized_target, watched, "
                "manual_checks_json, starred_findings_json) VALUES "
                "(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (self.cid, USER, "username", "πιθανό",
                 json.dumps(result, ensure_ascii=False), '["dns"]',
                 db.canonical_hash(result), "admin23123", db.utcnow(),
                 USER, 0, "[]", "[]"))
            self.iid = cur.lastrowid

    def tearDown(self):
        if self._old is None:
            os.environ.pop("DATA_DIR", None)
        else:
            os.environ["DATA_DIR"] = self._old

    def test_invalid_protection_rejected_everywhere(self):
        urls = [
            f"/api/cases/{self.cid}/report?protection=bogus",
            f"/api/cases/{self.cid}/export.zip?protection=bogus",
            f"/api/cases/{self.cid}/export/stix?protection=bogus",
            f"/api/cases/{self.cid}/export/csv?protection=bogus",
            f"/api/cases/{self.cid}/map/export?protection=bogus",
            f"/api/investigations/{self.iid}/export?protection=bogus",
        ]
        for url in urls:
            r = self.c.get(url)
            self.assertEqual(r.status_code, 400, (url, r.text[:200]))
        r = self.c.post("/api/investigations/ephemeral/export", json={
            "investigation": {"target": USER, "type": "username",
                              "result": make_inv()["result"] | {
                                  "target": USER, "type": "username"}},
            "format": "txt", "protection": "bogus"})
        self.assertEqual(r.status_code, 400, r.text)

    def test_protection_modes_and_legacy_filenames(self):
        for mode, suffix in (("standard", ""), ("partial", "-partial"),
                             ("strict", "-strict")):
            r = self.c.get(f"/api/cases/{self.cid}/report?format=json"
                           f"&protection={mode}")
            self.assertEqual(r.status_code, 200, (mode, r.text[:200]))
            self.assertIn(suffix + ".json",
                          r.headers["content-disposition"], mode)
            payload = r.json()
            self.assertEqual(payload["protection"], mode)
            if mode != "standard":
                for secret in (EMAIL, PHONE, USER, IBAN):
                    self.assertNotIn(secret, r.text, mode)
        legacy = self.c.get(
            f"/api/cases/{self.cid}/report?format=json&redacted=true")
        self.assertIn("-redacted.json", legacy.headers["content-disposition"])
        self.assertEqual(legacy.json()["protection"], "strict")
        self.assertTrue(legacy.json()["redaction"]["legacy_redacted"])

    def test_partial_wallet_exports(self):
        from pypdf import PdfReader

        # Synthetic Base58Check payloads and a fixed Ethereum test value.
        wallets = ("TBthewbwcZKTd99XrfwoUzpTtvmkoFqt9q",
                   "12vVetEDTqCWTy5uGQJ5xr8Kz92SZYDZxM",
                   "0x" + "acbd" * 10)
        with db.connect() as conn:
            for address in wallets:
                result = {"type": "wallet", "target": address, "sections": [],
                          "summary": f"{address[:6]}…{address[-4:]} example.org"}
                conn.execute(
                    "INSERT INTO investigations (case_id, target, type, confidence, "
                    "result_json, sources_json, sha256, created_by, created_at, "
                    "normalized_target) VALUES (?,?,?,?,?,?,?,?,?,?)",
                    (self.cid, address, "wallet", "πιθανό", json.dumps(result),
                     "[]", db.canonical_hash(result), "qa", db.utcnow(), address))

        def check(name, data):
            if name.endswith("pdf"):
                text = "".join(page.extract_text() for page in
                               PdfReader(io.BytesIO(data)).pages)
            elif name.endswith("json"):
                obj = json.loads(data)
                text = json.dumps(obj, ensure_ascii=False)
                if name != "manifest.json":
                    targets = [i["target"] for i in obj["investigations"]
                               if i["type"] == "wallet"]
                    self.assertEqual(targets, ["[wallet removed]"] * 3)
                    self.assertIn("example.org", text)
            else:
                text = data.decode()
            for address in wallets:
                self.assertNotIn(address[:6], text, name)
            if name != "manifest.json":
                self.assertIn("[wallet removed]", text, name)

        base = f"/api/cases/{self.cid}"
        for fmt in ("json", "html", "dossier", "txt", "pdf"):
            with self.subTest(fmt=fmt):
                response = self.c.get(f"{base}/report?format={fmt}&protection=partial")
                self.assertEqual(response.status_code, 200)
                check(fmt, response.content)
        response = self.c.get(f"{base}/export.zip?protection=partial")
        self.assertEqual(response.status_code, 200)
        with zipfile.ZipFile(io.BytesIO(response.content)) as archive:
            for name in ("manifest.json", "dossier.html", "report.html",
                         "report.pdf", "report.txt", "report.json"):
                with self.subTest(member=name):
                    check(name, archive.read(name))

    def test_zip_modes(self):
        strict = self.c.get(
            f"/api/cases/{self.cid}/export.zip?protection=strict")
        self.assertEqual(strict.status_code, 200, strict.text[:200])
        with zipfile.ZipFile(io.BytesIO(strict.content)) as zf:
            self.assertEqual(sorted(zf.namelist()),
                             ["dossier.html", "manifest.json"])
            blob = b"".join(zf.read(n) for n in zf.namelist()).decode()
            manifest = json.loads(zf.read("manifest.json"))
        for secret in (EMAIL, PHONE, USER):
            self.assertNotIn(secret, blob)
        self.assertEqual(manifest["protection"], "strict")
        self.assertEqual(manifest["exported_by"], "[removed]")
        self.assertEqual(manifest["app_version"], VERSION)

        partial = self.c.get(
            f"/api/cases/{self.cid}/export.zip?protection=partial")
        self.assertEqual(partial.status_code, 200, partial.text[:200])
        with zipfile.ZipFile(io.BytesIO(partial.content)) as zf:
            names = zf.namelist()
            blob = b"".join(zf.read(n) for n in names
                            if n.endswith((".html", ".txt", ".json"))
                            ).decode()
        self.assertIn("report.json", names)
        self.assertFalse(any(n.startswith("evidence/") for n in names))
        for secret in (EMAIL, PHONE, USER):
            self.assertNotIn(secret, blob)

    def test_stix_csv_map_modes(self):
        for kind in ("stix", "csv"):
            r = self.c.get(f"/api/cases/{self.cid}/export/{kind}"
                           "?protection=partial")
            self.assertEqual(r.status_code, 200, (kind, r.text[:200]))
            self.assertIn("-partial", r.headers["content-disposition"])
            for secret in (EMAIL, USER):
                self.assertNotIn(secret, r.text, kind)
        r = self.c.get(f"/api/cases/{self.cid}/map/export"
                       "?protection=strict")
        self.assertEqual(r.status_code, 200, r.text[:200])
        self.assertEqual(r.json()["protection"], "strict")
        self.assertNotIn(USER, r.text)

    def test_ephemeral_demo_traceability(self):
        inv = {"target": IBAN, "type": "iban", "ephemeral": True,
               "confidence": "πιθανό",
               "result": {"target": IBAN, "type": "iban",
                          "summary": f"iban {IBAN_FMT}", "sections": [],
                          "sources": []}}
        r = self.c.post("/api/investigations/ephemeral/export", json={
            "investigation": inv, "format": "json",
            "protection": "partial"})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertIn("-partial.json", r.headers["content-disposition"])
        payload = r.json()
        self.assertEqual(payload["protection"], "partial")
        self.assertNotIn(IBAN, r.text)
        self.assertIn("traceability", payload)


if __name__ == "__main__":
    unittest.main()
