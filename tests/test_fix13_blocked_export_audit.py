"""FIX-13 regression tests: a blocked export is not logged as exported.

Synthetic data, offline. Exports are blocked either by making the residual
validator report a finding, or by making their producer raise. (The username
target "id" used to block them by itself, until «?id=» stopped counting as a
surviving username.)"""
import json
import os
import tempfile
import unittest
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="osint-fix13-"))
os.environ.setdefault("AUTH_ENABLED", "true")
os.environ.setdefault("MONITORING_SCHEDULER", "false")

import httpx  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app import auth, collab, db, geo_timeline, main, redaction, reports  # noqa: E402

FORMATS = ("html", "pdf", "json", "txt")
SUCCESS = {"investigation_exported", "demo_export", "report_exported",
           "dossier_exported", "case_exported_zip", "stix_exported",
           "csv_exported", "map_exported"}


async def _offline(self, request, *args, **kwargs):
    raise httpx.ConnectError("offline (test)", request=request)


def _blocked(*args, **kwargs):
    raise redaction.RedactionValidationError(["username"], "partial")


def _residual_found():
    """The real validation path, with a finding in every protected export."""
    return mock.patch.object(
        redaction.Redactor, "find_residuals",
        lambda self, value, _key="": [] if self.mode == "standard"
        else ["username"])


def _broken(*args, **kwargs):
    raise RuntimeError("synthetic failure")


def _rows(after=0):
    with db.connect() as conn:
        return [dict(r) for r in conn.execute(
            "SELECT * FROM audit_log WHERE id>? ORDER BY id", (after,))]


def _last_id():
    rows = _rows()
    return rows[-1]["id"] if rows else 0


class BlockedExportAudit(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        env = mock.patch.dict(os.environ, {
            "DATA_DIR": tempfile.mkdtemp(prefix="osint-fix13-")})
        env.start()
        cls.addClassCleanup(env.stop)
        patcher = mock.patch.object(httpx.AsyncClient, "send", _offline)
        patcher.start()
        cls.addClassCleanup(patcher.stop)
        main._rate.clear()
        db.init_db()
        auth.create_user("f13admin", "f13admin-password-123", "admin")
        auth.create_user("f13demo", "f13demo-password-123", "investigator",
                         is_demo=True)
        cls.client = cls.login("f13admin")
        cls.demo = cls.login("f13demo")
        cls.cid = cls.client.post(
            "/api/cases", json={"title": "fix13 case"}).json()["id"]
        r = cls.client.post("/api/investigate", json={
            "target": "id", "type": "username", "case_id": cls.cid,
            "force": True})
        assert r.status_code == 200, r.text
        cls.result = r.json()
        cls.inv = cls.result["id"]

    @classmethod
    def login(cls, name):
        client = TestClient(main.app)
        client.__enter__()
        cls.addClassCleanup(client.__exit__, None, None, None)
        r = client.post("/api/auth/login", json={
            "username": name, "password": f"{name}-password-123"})
        assert r.status_code == 200, r.text
        return client

    def call(self, send):
        main._rate.clear()
        mark = _last_id()
        return send(), _rows(mark)

    def ephemeral(self, client, fmt, protection):
        return lambda: client.post("/api/investigations/ephemeral/export", json={
            "format": fmt, "protection": protection,
            "investigation": self.result})

    def get(self, url):
        return lambda: self.client.get(url)

    def paths(self, protection):
        """(label, request, success action, audit format) of every path."""
        case = f"/api/cases/{self.cid}"
        q = f"protection={protection}"
        for fmt in FORMATS:
            yield (f"single {fmt}",
                   self.get(f"/api/investigations/{self.inv}/export?format={fmt}&{q}"),
                   "investigation_exported", fmt)
            yield (f"ephemeral {fmt}", self.ephemeral(self.client, fmt, protection),
                   "investigation_exported", fmt)
            yield (f"demo {fmt}", self.ephemeral(self.demo, fmt, protection),
                   "demo_export", fmt)
        for fmt in FORMATS + ("dossier",):
            yield (f"case {fmt}", self.get(f"{case}/report?format={fmt}&{q}"),
                   "dossier_exported" if fmt == "dossier" else "report_exported",
                   fmt)
        yield ("zip", self.get(f"{case}/export.zip?{q}"), "case_exported_zip", "zip")
        yield ("stix", self.get(f"{case}/export/stix?{q}"), "stix_exported", "stix")
        yield ("csv", self.get(f"{case}/export/csv?{q}"), "csv_exported", "csv")
        for fmt in ("csv", "geojson"):
            yield (f"map {fmt}", self.get(f"{case}/map/export?format={fmt}&{q}"),
                   "map_exported", fmt)

    def assert_blocked(self, label, response, rows, fmt):
        self.assertEqual(response.status_code, 422, (label, response.text[:200]))
        self.assertEqual([r["action"] for r in rows], ["export_blocked"], label)
        self.assertEqual(rows[0]["details"],
                         f"μορφή: {fmt} protection=partial", label)

    def test_validator_findings_are_not_logged_as_exports(self):
        # These four have no rendered document to validate.
        unvalidated = {"stix", "csv", "map csv", "map geojson"}
        with _residual_found():
            for label, send, _, fmt in self.paths("partial"):
                if label in unvalidated:
                    continue
                with self.subTest(label):
                    self.assert_blocked(label, *self.call(send), fmt)

    def test_every_path_when_validation_fails(self):
        patches = [mock.patch.object(reports, n, _blocked) for n in (
            "report_html", "report_pdf", "report_json", "report_txt",
            "dossier_html")]
        patches += [mock.patch.object(collab, n, _blocked)
                    for n in ("export_stix", "export_csv")]
        patches += [mock.patch.object(geo_timeline, n, _blocked)
                    for n in ("points_csv", "points_geojson")]
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)
        for label, send, _, fmt in self.paths("partial"):
            with self.subTest(label):
                self.assert_blocked(label, *self.call(send), fmt)

    def test_successful_exports_are_still_logged_once(self):
        for label, send, action, _ in self.paths("strict"):
            with self.subTest(label):
                response, rows = self.call(send)
                self.assertEqual(response.status_code, 200,
                                 (label, response.text[:200]))
                self.assertEqual([r["action"] for r in rows], [action])
                self.assertTrue(rows[0]["details"].endswith("protection=strict"))

    def test_unexpected_failure_logs_nothing(self):
        for module, name, url in (
                (reports, "report_html", "report?format=html"),
                (collab, "export_csv", "export/csv?protection=standard")):
            with self.subTest(name), mock.patch.object(module, name, _broken):
                main._rate.clear()
                mark = _last_id()
                with self.assertRaises(RuntimeError):
                    self.client.get(f"/api/cases/{self.cid}/{url}")
                self.assertEqual(_rows(mark), [])

    def test_blocked_attempt_is_displayed_in_both_languages(self):
        url = f"/api/cases/{self.cid}/report?format=pdf&protection=partial"
        with _residual_found():
            response, rows = self.call(self.get(url))
        self.assert_blocked("pdf", response, rows, "pdf")
        for lang, expected in (("el", "μορφή: pdf protection=partial"),
                               ("en", "format: pdf protection=partial")):
            shown = self.client.get(
                f"/api/audit?case_id={self.cid}&lang={lang}").json()[0]
            self.assertEqual((shown["action"], shown["details"]),
                             ("export_blocked", expected))

    def test_blocked_attempt_does_not_complete_the_export_checklist(self):
        cid = self.client.post(
            "/api/cases", json={"title": "fix13 checklist"}).json()["id"]
        with mock.patch.object(reports, "report_html", _blocked):
            response, _ = self.call(self.get(
                f"/api/cases/{cid}/report?format=html&protection=partial"))
        self.assertEqual(response.status_code, 422)
        items = {i["key"]: i for i in main.case_checklist(cid)}
        self.assertFalse(items["export"]["done"], json.dumps(items["export"]))

    def test_existing_records_are_not_modified(self):
        before = _rows()
        with _residual_found():
            self.call(self.get(
                f"/api/cases/{self.cid}/report?format=txt&protection=partial"))
        self.assertEqual(_rows()[:len(before)], before)


if __name__ == "__main__":
    unittest.main()
