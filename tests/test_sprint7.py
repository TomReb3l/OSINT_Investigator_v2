"""Sprint 7 v2.7.0: correlations, manual links, centrality, transforms."""
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="osint-test7-"))
os.environ.setdefault("AUTH_ENABLED", "true")

from fastapi.testclient import TestClient  # noqa: E402

from app import correlation, db, main, reports  # noqa: E402


def inv(inv_id, case_id, type_, target, entities=None, sections=None):
    return {"id": inv_id, "case_id": case_id, "type": type_, "target": target,
            "created_at": "2026-12-19T00:00:00Z", "case_title": f"Case {case_id}",
            "result": {"summary": "", "entities": entities or
                       [{"type": type_, "value": target}],
                       "sections": sections or []}}


class CorrelationUnitTests(unittest.TestCase):
    def test_exact_email_confirmed_username_probable(self):
        invs = [
            inv(1, 10, "email", "Person@Example.gr"),
            inv(2, 11, "username", "personx",
                entities=[{"type": "username", "value": "personx"},
                          {"type": "email", "value": "person@example.gr"}]),
            inv(3, 10, "username", "PersonX"),
        ]
        corrs = correlation.find_correlations(10, invs)
        by_type = {c["entities"][0]["type"]: c for c in corrs}
        self.assertEqual(by_type["email"]["confidence"], "επιβεβαιωμένο")
        self.assertTrue(by_type["email"]["cross_case"])
        self.assertEqual(by_type["username"]["confidence"], "πιθανό")
        self.assertIn("does not prove identity",
                      by_type["username"]["explanation_en"])

    def test_avatar_probable_and_hash_confirmed(self):
        avatar = [{"title": "Profile", "items": [
            {"label": "Avatar", "value": "https://cdn.example.gr/a.png"}],
            "links": []}]
        h = "a" * 64
        invs = [inv(1, 10, "username", "alpha", sections=avatar),
                inv(2, 10, "username", "beta", sections=avatar),
                inv(3, 10, "hash", h), inv(4, 10, "file", "x.bin",
                    entities=[{"type": "hash", "value": h}])]
        corrs = correlation.find_correlations(10, invs)
        kinds = {c["kind"]: c for c in corrs}
        self.assertEqual(kinds["avatar_url"]["confidence"], "πιθανό")
        self.assertEqual(kinds["same_hash"]["confidence"], "επιβεβαιωμένο")

    def test_centrality_and_bridge(self):
        nodes = [{"id": x, "type": "domain", "value": x}
                 for x in ("a", "b", "c", "d")]
        edges = [{"source": "a", "target": "b"},
                 {"source": "b", "target": "c"},
                 {"source": "c", "target": "d"}]
        analysis = {a["id"]: a for a in correlation.analyse_graph(nodes, edges)}
        self.assertEqual(analysis["b"]["degree"], 2)
        self.assertGreater(analysis["b"]["betweenness"], 0)
        self.assertTrue(analysis["b"]["articulation"])
        self.assertTrue(analysis["c"]["bridge"])
        self.assertFalse(analysis["a"]["bridge"])

    def test_transforms_and_relation_canonicalisation(self):
        self.assertIn("investigate", correlation.transforms_for(
            {"type": "email", "value": "a@b.gr"}))
        self.assertNotIn("investigate", correlation.transforms_for(
            {"type": "image", "value": "x"}))
        self.assertEqual(correlation.canonical_relation("works with"),
                         "συνεργάζεται με")
        self.assertIsNone(correlation.canonical_relation("cousin-ish"))

    def test_migration_adds_link_columns_preserving_rows(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            old = Path(tmp) / "osint.db"
            conn = sqlite3.connect(old)
            conn.execute("""CREATE TABLE entity_links (
                id INTEGER PRIMARY KEY, case_id INTEGER, source_entity TEXT,
                target_entity TEXT, relation TEXT, created_by TEXT,
                created_at TEXT)""")
            conn.execute("INSERT INTO entity_links VALUES "
                         "(1,1,'email:a@b.gr','phone:+306971234567',"
                         "'συνδέεται με','admin','2026-01-01')")
            conn.commit(); conn.close()
            with mock.patch.dict(os.environ, {"DATA_DIR": tmp}):
                db.init_db()
                with db.connect() as c:
                    cols = {r[1] for r in c.execute(
                        "PRAGMA table_info(entity_links)")}
                    row = c.execute("SELECT * FROM entity_links").fetchone()
            self.assertTrue({"note", "confidence", "updated_by",
                             "updated_at"} <= cols)
            self.assertEqual(row["source_entity"], "email:a@b.gr")
            self.assertEqual(row["confidence"], "ανεπιβεβαίωτο")


class Sprint7ApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Own empty user database: /api/auth/setup below only works on an
        # empty users table, so this class must not depend on which module
        # ran before it (e.g. test_sprint20 creates users in the shared DB).
        env = mock.patch.dict(os.environ, {
            "DATA_DIR": tempfile.mkdtemp(prefix="osint-test7-api-"),
            "AUTH_ENABLED": "true"})
        env.start()
        cls.addClassCleanup(env.stop)
        db.init_db()
        cls.client = TestClient(main.app)
        cls.client.__enter__()
        cls.client.post("/api/auth/setup", json={
            "username": "admin", "password": "test-password-123"})
        login = cls.client.post("/api/auth/login", json={
            "username": "admin", "password": "test-password-123"})
        assert login.status_code == 200, login.text

    @classmethod
    def tearDownClass(cls):
        cls.client.__exit__(None, None, None)

    def test_links_crud_correlations_transform_dossier(self):
        c = self.client
        case_id = c.post("/api/cases", json={"title": "Sprint7"}).json()["id"]
        other_id = c.post("/api/cases", json={"title": "Sprint7 other"}).json()["id"]
        # Phone lookup is local; same number in two cases = exact correlation.
        for cid in (case_id, other_id):
            r = c.post("/api/investigate", json={
                "target": "6971234567", "case_id": cid})
            self.assertEqual(r.status_code, 200, r.text)

        graph = c.get(f"/api/cases/{case_id}/graph").json()
        phone = next(n for n in graph["nodes"] if n["type"] == "phone")
        self.assertIn("investigate", phone["transforms"])
        self.assertIn("central", graph)
        self.assertGreaterEqual(graph["correlations_count"], 1)

        corrs = c.get(f"/api/cases/{case_id}/correlations").json()
        exact = [x for x in corrs["correlations"]
                 if x["confidence"] == "επιβεβαιωμένο"]
        self.assertTrue(exact)
        self.assertTrue(any(x["cross_case"] for x in exact))
        probable_only = c.get(
            f"/api/cases/{case_id}/correlations?confidence=probable").json()
        self.assertTrue(all(x["confidence"] == "πιθανό"
                            for x in probable_only["correlations"]))

        created = c.post(f"/api/cases/{case_id}/links", json={
            "source_entity": "phone:+306971234567",
            "target_entity": "email:Person@Example.gr",
            "relation": "works with", "confidence": "probable",
            "note": "seen together"})
        self.assertEqual(created.status_code, 200, created.text)
        link = created.json()["link"]
        self.assertEqual(link["relation"], "συνεργάζεται με")
        self.assertEqual(link["target_entity"], "email:person@example.gr")

        updated = c.put(f"/api/cases/{case_id}/links/{link['id']}", json={
            "source_entity": link["source_entity"],
            "target_entity": link["target_entity"],
            "relation": "συνδεδεμένος λογαριασμός",
            "confidence": "πιθανό", "note": "updated"})
        self.assertEqual(updated.json()["link"]["note"], "updated")

        graph = c.get(f"/api/cases/{case_id}/graph").json()
        manual = [e for e in graph["edges"] if e.get("manual")]
        self.assertTrue(manual)
        self.assertEqual(manual[0]["link_id"], link["id"])

        # Transform: cross-case + watch + duplicate investigate (no network).
        cross = c.post(f"/api/cases/{case_id}/transform", json={
            "entity_id": phone["id"], "action": "cross_case"})
        self.assertEqual(cross.status_code, 200, cross.text)
        self.assertTrue(cross.json()["matches"])
        watch = c.post(f"/api/cases/{case_id}/transform", json={
            "entity_id": phone["id"], "action": "watch"})
        self.assertTrue(watch.json()["watched_investigation_ids"])
        dup = c.post(f"/api/cases/{case_id}/transform", json={
            "entity_id": phone["id"], "action": "investigate"})
        self.assertTrue(dup.json()["duplicate"])

        dossier = c.get(
            f"/api/cases/{case_id}/report?format=dossier&redacted=true&lang=el")
        self.assertEqual(dossier.status_code, 200)
        self.assertIn("Συσχετίσεις", dossier.text)
        self.assertIn("Χειροκίνητες σχέσεις", dossier.text)
        self.assertIn("Κεντρικές οντότητες", dossier.text)
        self.assertNotIn("+306971234567", dossier.text)
        self.assertNotIn("person@example.gr", dossier.text)

        deleted = c.delete(f"/api/cases/{case_id}/links/{link['id']}")
        self.assertTrue(deleted.json()["ok"])
        audit = c.get(f"/api/audit?case_id={case_id}").json()
        actions = {a["action"] for a in audit}
        self.assertTrue({"correlations_viewed", "entity_linked",
                         "entity_link_updated", "entity_link_deleted",
                         "graph_transform"} <= actions)

    def test_redaction_masks_correlation_entities(self):
        html = reports.dossier_html(
            {"title": "T", "status": "ανοικτή", "created_by": "admin",
             "created_at": "2026-01-01", "reference": "", "priority": "κανονική",
             "investigator_name": "", "investigator_unit": "",
             "executive_summary": "", "description": "", "legal_basis": ""},
            [], [], [], [], lang="en", redacted=True,
            correlations=[{"kind": "shared_entity",
                           "confidence": "επιβεβαιωμένο",
                           "entities": [{"type": "email",
                                         "value": "person@example.gr"}],
                           "explanation_en": "Exact match person@example.gr",
                           "explanation_el": "", "investigation_ids": [1]}],
            manual_links=[], central=[])
        self.assertIn("Correlations", html)
        self.assertNotIn("person@example.gr", html)


if __name__ == "__main__":
    unittest.main()
