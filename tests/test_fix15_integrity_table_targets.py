"""FIX-15 regression tests: the dossier integrity table masks targets.

In partial/strict exports the «[id] type: target» rows showed targets the
heading had removed. Synthetic data, offline."""
import io
import os
import re
import tempfile
import unittest
import zipfile
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="osint-fix15-"))
os.environ.setdefault("AUTH_ENABLED", "true")
os.environ.setdefault("MONITORING_SCHEDULER", "false")

import httpx  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app import auth, db, main  # noqa: E402

TARGETS = {
    "username": "qafifteenuser", "email": "qa.fifteen@example.net",
    "domain": "fifteen-domain.example.org", "ip": "203.0.113.77",
    "phone": "+30 6912345615", "url": "https://fifteen.example.com/a/page",
    "wallet": "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
    "iban": "GR1601101250000000012300695", "taxid": "094019245",
    "company": "Fifteen Synthetic Trading AE",
    "hash": "d41d8cd98f00b204e9800998ecf8427e", "plate": "ABC1515",
    "vin": "WVWZZZ1JZXW000015", "person": "Fifteen Synthetic Person",
    "onion": "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion",
    "darkweb": "dark.fifteen@example.net",
}


async def _offline(self, request, *args, **kwargs):
    raise httpx.ConnectError("offline (test)", request=request)


def integrity_rows(document):
    """(label, sha256) rows of the integrity table."""
    section = re.split(r"<h2>(?:Έλεγχος ακεραιότητας|Integrity check)</h2>",
                       document, maxsplit=1)[1].split("<h2>")[0]
    return re.findall(r"<tr><td>(.*?)</td><td>.*?</td><td><code>(\w*)</code>",
                      section)


class IntegrityTableTargets(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        env = mock.patch.dict(os.environ, {
            "DATA_DIR": tempfile.mkdtemp(prefix="osint-fix15-")})
        env.start()
        cls.addClassCleanup(env.stop)
        patcher = mock.patch.object(httpx.AsyncClient, "send", _offline)
        patcher.start()
        cls.addClassCleanup(patcher.stop)
        main._rate.clear()
        db.init_db()
        auth.create_user("f15admin", "f15admin-password-123", "admin")
        cls.client = TestClient(main.app)
        cls.client.__enter__()
        cls.addClassCleanup(cls.client.__exit__, None, None, None)
        assert cls.client.post("/api/auth/login", json={
            "username": "f15admin",
            "password": "f15admin-password-123"}).status_code == 200
        cls.cid = cls.client.post(
            "/api/cases", json={"title": "Synthetic fix15"}).json()["id"]
        for type_, target in TARGETS.items():
            main._rate.clear()
            r = cls.client.post("/api/investigate", json={
                "target": target, "type": type_, "case_id": cls.cid,
                "force": True})
            assert r.status_code == 200, (type_, r.text)
        cls.stored = cls.snapshot()

    @classmethod
    def snapshot(cls):
        with db.connect() as conn:
            return [tuple(x) for x in conn.execute(
                "SELECT id, type, target, result_json, sha256 "
                "FROM investigations ORDER BY id")]

    def get(self, url):
        main._rate.clear()
        r = self.client.get(f"/api/cases/{self.cid}/{url}")
        self.assertEqual(r.status_code, 200, (url, r.text[:200]))
        return r

    def dossiers(self, level, lang):
        query = f"protection={level}&lang={lang}"
        yield "dossier", self.get(f"report?format=dossier&{query}").text
        with zipfile.ZipFile(io.BytesIO(
                self.get(f"export.zip?{query}").content)) as z:
            yield "zip", z.read("dossier.html").decode()

    def test_targets_are_masked_for_every_type(self):
        for level in ("partial", "strict"):
            for lang in ("el", "en"):
                for name, document in self.dossiers(level, lang):
                    rows = integrity_rows(document)
                    self.assertEqual(len(rows), len(self.stored))
                    for (label, sha), stored in zip(rows, self.stored):
                        inv_id, type_, target, _, stored_sha = stored
                        with self.subTest((name, level, lang, type_)):
                            self.assertTrue(
                                label.startswith(f"[{inv_id}] {type_}: "), label)
                            self.assertNotIn(target, label)
                            if type_ == "wallet":
                                self.assertEqual(label, f"[{inv_id}] wallet: [wallet removed]")
                            else:
                                self.assertRegex(label, r"removed\]" if level == "strict"
                                                 else r"\*|…")
                            self.assertEqual(sha, stored_sha)

    def test_standard_and_stored_data_are_unchanged(self):
        for name, document in self.dossiers("standard", "en"):
            labels = [label for label, _ in integrity_rows(document)]
            for label, stored in zip(labels, self.stored):
                self.assertTrue(label.endswith(stored[2]), (name, label))
        self.get("report?format=dossier&protection=strict")
        self.assertEqual(self.snapshot(), self.stored)


if __name__ == "__main__":
    unittest.main()
