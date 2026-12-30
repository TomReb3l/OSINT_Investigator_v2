"""1.5.2: regressions reported by the MUSE RUN 03b test of 1.5.1."""
from __future__ import annotations

import asyncio
import json
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("OSINT_LIST_DOWNLOADS", "false")
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app import db, i18n, lookups  # noqa: E402

GREEK = re.compile("[α-ωά-ώ]{3,}")


def _english_result(target):
    """A result as lookups produce it for an English request."""
    canonical = {"type": "domain", "target": target, "summary": "Δεν βρέθηκε",
                 "sections": [], "caveats": [], "sources": [], "entities": []}
    variants = {lang: i18n.translate_result(canonical, lang) for lang in ("el", "en")}
    return {**variants["en"], "result_i18n": variants}


class SavedResultsFollowTheLanguage(unittest.TestCase):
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

    def test_english_record_is_shown_and_exported_in_greek(self):
        case = self.client.post("/api/cases", json={"title": "greek copy"}).json()
        stored = self.main.store_investigation(
            _english_result("copy.example"), case["id"], "ανεπιβεβαίωτο", "admin")
        loaded = self.client.get(f"/api/investigations/{stored['id']}").json()
        self.assertEqual(loaded["result_i18n"]["el"]["summary"], "Δεν βρέθηκε")
        self.assertEqual(loaded["result"]["lang"], "en")
        self.assertEqual(loaded["sha256"], db.canonical_hash(loaded["result"]))
        self.assertNotIn("result_el_json", json.dumps(loaded))
        report = f"/api/cases/{case['id']}/report?format=txt&lang="
        self.assertIn("Δεν βρέθηκε", self.client.get(report + "el").text)
        self.assertNotIn("Δεν βρέθηκε", self.client.get(report + "en").text)


class DarkWebSection(unittest.TestCase):
    def test_english_run_keeps_a_greek_variant(self):
        async def fake(target):
            return {"type": "domain", "target": target, "summary": "", "sections": [],
                    "caveats": [], "sources": [], "entities": []}

        with mock.patch.dict(lookups.LOOKUP_FUNCS, {"domain": fake}):
            result = asyncio.run(lookups.investigate("example.com", "domain", lang="en"))
        def dark(lang):
            return [s for s in result["result_i18n"][lang]["sections"]
                    if s.get("kind") == "darkweb"][0]
        self.assertRegex(dark("el")["title"] + dark("el")["warning"], GREEK)
        english = dark("en")
        for text in [english["title"], english["warning"],
                     *(i.get("value", "") for i in english["items"]),
                     *(i.get("caveat", "") for i in english["items"])]:
            self.assertNotRegex(str(text), GREEK)


class FrontendSources(unittest.TestCase):
    js = (ROOT / "static" / "app.js").read_text(encoding="utf-8")

    def test_buttons_released_before_the_refresh(self):
        handler = self.js[self.js.index('$("deeppivotbtn").onclick'):]
        self.assertLess(handler.index("resetPivotControls()"),
                        handler.index("await loadInvestigations()"))

    def test_counters_name_every_category(self):
        for line in self.js.splitlines():
            if line.strip().startswith("sources_counter_detail:"):
                self.assertIn("{local}", line)
                self.assertIn("{partial}", line)

    def test_language_switch_redraws_badge_and_draft(self):
        body = self.js[self.js.index("async function setLang("):][:600]
        self.assertIn("updateTypeBadge()", body)
        self.assertIn("renderDraftSaved()", body)

    def test_screen_is_redrawn_before_any_request(self):
        """RUN 03c: on a slow server the results stayed in the old language."""
        body = self.js[self.js.index("async function setLang("):]
        body = body[:body.index("\n}\n")]
        first_request = body.index("await ")
        self.assertLess(body.index("rerenderResultsForLang()"), first_request)
        self.assertLess(body.index("renderCaseSelect(casesCache)"), first_request)
        self.assertLess(body.index("renderCaseList(casesCache)"), first_request)

    def test_username_result_counts_platforms_one_by_one(self):
        """RUN 03c: source counters count a group of checks as one source."""
        self.assertIn("platformCounterText(inv, r)", self.js)
        self.assertEqual(self.js.count("platform_counter_detail: "), 2)
        self.assertEqual(self.js.count("const rank = { found: 3"), 1)


if __name__ == "__main__":
    unittest.main()
