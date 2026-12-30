"""1.5.0: pivot engine — budget, stop conditions, provenance."""
from __future__ import annotations

import asyncio
import os
import sys
import tempfile
import unittest
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("OSINT_LIST_DOWNLOADS", "false")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app import (correlation, db, entity_resolution, i18n, lookups,  # noqa: E402
                 pivot_engine)


def _pivot(pivot_id, type_="domain"):
    return {"id": pivot_id, "type": type_, "value": f"v{pivot_id}"}


def _run(first, children=None, *, cancel_after=None, delay=0.0, **limits):
    done = []

    async def investigate(pivot):
        await asyncio.sleep(delay)
        done.append(pivot["id"])
        return {"new": (children or {}).get(pivot["id"], [])}

    async def cancelled():
        return cancel_after is not None and len(done) >= cancel_after

    options = {"max_depth": 3, "max_runs": 30, "max_seconds": 60, **limits}
    outcome = asyncio.run(pivot_engine.run(
        first, investigate=investigate, cancelled=cancelled,
        order=lambda pivots: pivot_engine.rank(pivots, lambda p: 0), **options))
    return done, outcome


TREE = {1: [_pivot(2)], 2: [_pivot(3)], 3: [_pivot(4)]}


class Budget(unittest.TestCase):
    def test_three_levels(self):
        done, outcome = _run([_pivot(1)], TREE)
        self.assertEqual(done, [1, 2, 3])
        self.assertEqual([r["depth"] for r in outcome["results"]], [1, 2, 3])
        self.assertEqual(outcome["stop_reason"], "max_depth")

    def test_stops(self):
        self.assertEqual(_run([_pivot(1)])[1]["stop_reason"], "done")
        done, outcome = _run([_pivot(1), _pivot(2)], max_runs=1)
        self.assertEqual((done, outcome["stop_reason"]), ([1], "max_runs"))
        done, outcome = _run([_pivot(1), _pivot(2)], cancel_after=1)
        self.assertEqual((done, outcome["stop_reason"]), ([1], "cancelled"))
        done, outcome = _run([_pivot(1)], delay=1, max_seconds=0.05)
        self.assertEqual((done, outcome["stop_reason"]), ([], "max_seconds"))

    def test_one_failure_does_not_stop_the_run(self):
        async def investigate(pivot):
            if pivot["id"] == 1:
                raise ValueError("boom")
            return {}

        async def cancelled():
            return False

        outcome = asyncio.run(pivot_engine.run(
            [_pivot(1), _pivot(2)], investigate=investigate, cancelled=cancelled,
            order=list, max_depth=1, max_runs=5, max_seconds=30))
        self.assertEqual([r["ok"] for r in outcome["results"]], [False, True])

    def test_ranking_prefers_new_and_cheap(self):
        order = pivot_engine.rank(
            [_pivot(1, "ip"), _pivot(2, "phone"), _pivot(3, "email")],
            lambda p: 1 if p["type"] == "email" else 0)
        self.assertEqual([p["id"] for p in order], [2, 1, 3])
        self.assertIn("προηγούμενες", order[-1]["why"])
        self.assertNotRegex(i18n.translate_text(order[-1]["why"], "en"), "[α-ω]")


class Provenance(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from fastapi.testclient import TestClient
        from app import main
        cls.main = main
        cls.env = mock.patch.dict(os.environ, {"AUTH_ENABLED": "false"})
        cls.env.start()
        cls.client = TestClient(main.app)
        cls.client.__enter__()

    @classmethod
    def tearDownClass(cls):
        cls.client.__exit__(None, None, None)
        cls.env.stop()

    def test_chain_of_three_pivots(self):
        """A synthetic case: domain -> e-mail -> username -> domain."""
        chain = {"start.example": [("email", "a@next.example")],
                 "a@next.example": [("username", "demo_chain")],
                 "demo_chain": [("domain", "last.example")]}

        async def fake(target, type_, **options):
            result = {"type": type_, "target": target, "summary": "demo",
                      "lang": "el", "caveats": [], "sources": [],
                      "sections": [], "entities": [
                          {"type": t, "value": v, "source": "δοκιμή"}
                          for t, v in chain.get(target, [])]}
            if options.get("provenance"):
                result["sections"].append(options["provenance"])
            return result

        case = self.client.post("/api/cases", json={"title": "pivot chain"}).json()
        url = f"/api/cases/{case['id']}/deep-pivot"
        with mock.patch.object(lookups, "investigate", fake):
            self.main.store_investigation(
                asyncio.run(fake("start.example", "domain")), case["id"],
                "ανεπιβεβαίωτο", "admin")
            pending = self.client.post(url, json={}).json()["pending_count"]
            outcome = self.client.post(
                url, json={"confirm_count": pending, "max_depth": 3}).json()
        self.assertEqual(outcome["failed"], 0, outcome)
        with db.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM investigations WHERE case_id=? AND target=?",
                (case["id"], "last.example")).fetchall()
        sections = db.investigation_to_dict(rows[0])["result"]["sections"]
        steps = [i["value"] for s in sections if s.get("kind") == "provenance"
                 for i in s["items"]]
        self.assertEqual(len(steps), 3)
        self.assertIn("email a@next.example ← domain start.example", steps[0])
        self.assertIn("domain last.example ← username demo_chain", steps[2])
        self.assertIn("πηγή: δοκιμή", steps[2])

    def test_cancel_without_run(self):
        case = self.client.post("/api/cases", json={"title": "idle"}).json()
        response = self.client.post(f"/api/cases/{case['id']}/deep-pivot/cancel")
        self.assertEqual(response.json(), {"cancelling": False})


class EntityResolution(unittest.TestCase):
    def test_names_across_scripts_and_order(self):
        key = entity_resolution.name_key
        self.assertEqual(key("Γιώργος Δοκιμάκης"), key("Dokimakis Giorgos"))
        self.assertNotEqual(key("Γιώργος Δοκιμάκης"), key("Γιώργος Παραδείγματος"))
        self.assertEqual(key("Γιώργος"), "")

    def test_similar_names_stay_probable_and_separate(self):
        invs = [{"id": n, "case_id": 1, "type": "person", "target": name,
                 "result": {}}
                for n, name in enumerate(("Ελένη Δοκιμίδου", "Eleni Dokimidou"), 1)]
        found = [c for c in correlation.find_correlations(1, invs)
                 if c["kind"] == "similar_name"]
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["confidence"], "πιθανό")
        self.assertEqual(len(found[0]["entities"]), 2)

    def test_record_older_than_registration(self):
        sections = [{"items": [
            {"label": "Καταχώρηση", "value": "2024-05-01"},
            {"label": "Wayback — καταγραφές (CDX)",
             "value": "Πλήθος: 3 · πρώτη: 2012-01-02 10:00"},
            {"label": "Ισχύς πιστοποιητικών", "value": "έναρξη από: 2025-01-01"}]}]
        conflicts = entity_resolution.timeline_conflicts(sections)
        self.assertEqual(len(conflicts), 1)
        self.assertIn("2012-01-02", conflicts[0]["value"])
        english = i18n.translate_text(conflicts[0]["value"], "en")
        self.assertNotRegex(english, "[α-ω]")
        self.assertEqual(entity_resolution.timeline_conflicts([{"items": []}]), [])


if __name__ == "__main__":
    unittest.main()
