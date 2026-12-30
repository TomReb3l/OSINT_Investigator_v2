"""Regressions from the fourth external test pass (v1.5.3)."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("AUTH_ENABLED", "false")

from fastapi.testclient import TestClient  # noqa: E402

from app import main, platforms  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


def site(name: str) -> dict:
    return next(s for s in platforms.catalogue() if s["name"] == name)


class DeepPivotWithManyPending(unittest.TestCase):
    def test_a_run_starts_with_more_than_a_hundred_pending(self):
        """The confirmation was rejected, so a second run never started."""
        finished = {"results": [], "stop_reason": "done", "seconds": 0}
        # Other modules of the suite may leave authentication switched on.
        no_auth = mock.patch.dict(os.environ, {"AUTH_ENABLED": "false"})
        engine = mock.patch.object(main.pivot_engine, "run",
                                   mock.AsyncMock(return_value=finished))
        # The limiter is shared by the whole suite; this test is not about it.
        no_limit = mock.patch.object(main, "rate_check")
        with no_auth, no_limit, engine, TestClient(main.app) as client:
            case = client.post("/api/cases", json={"title": "many"}).json()
            main.store_investigation(
                {"type": "domain", "target": "many.example", "summary": "",
                 "sections": [], "caveats": [], "sources": [],
                 "entities": [{"type": "domain", "value": f"h{i}.many.example"}
                              for i in range(130)]},
                case["id"], "x", "admin")
            url = f"/api/cases/{case['id']}/deep-pivot"
            pending = client.post(url, json={}).json()["pending_count"]
            self.assertGreater(pending, 100)
            answer = client.post(url, json={"confirm_count": pending})
        self.assertEqual(answer.status_code, 200, answer.text)
        self.assertFalse(answer.json()["needs_confirmation"])


class FindsTheProfilePageCannotShow(unittest.TestCase):
    def test_the_link_is_the_evidence(self):
        for name in ("Duolingo", "Freelancer", "Topcoder"):
            item = platforms._found_item(site(name), "someone")
            self.assertEqual(
                item["url"], site(name)["probe"].replace("{u}", "someone"))
            self.assertIn("απόδειξη", item["value"])

    def test_other_sites_still_link_to_the_profile(self):
        other = site("Lichess")
        item = platforms._found_item(other, "someone")
        self.assertEqual(item["url"], platforms.profile_url(other, "someone"))


class DuplicateNoticeFollowsTheLanguage(unittest.TestCase):
    def test_every_text_of_the_notice_is_retranslated(self):
        js = (ROOT / "static" / "app.js").read_text(encoding="utf-8")
        for key in ("duplicate_title", "duplicate_open", "duplicate_rerun"):
            self.assertIn(f'data-i18n="{key}"', js)
        self.assertIn('querySelectorAll("[data-type-label]")', js)

class StopStatusAgreesWithNextItems(unittest.TestCase):
    def test_the_lead_list_is_refreshed_before_the_status_line(self):
        """RUN 04b: 124 leads in the status line, still 92 under Next items."""
        js = (ROOT / "static" / "app.js").read_text(encoding="utf-8")
        body = js[js.index("const r = await waitForPivotRun(deepRunCase);"):]
        self.assertLess(body.index("await loadPivots();"),
                        body.index('t("deep_modules"'))

class NarrowPhoneLayout(unittest.TestCase):
    def test_the_header_and_the_case_filters_make_room_for_greek(self):
        """At 360px the title shrank to one letter and a filter label was cut."""
        css = (ROOT / "static" / "styles.css").read_text(encoding="utf-8")
        narrow = css[css.index("narrow phones: the name"):]
        self.assertIn("#userbox .username{display:none}", narrow)
        self.assertIn(".brand h1{white-space:normal", narrow)
        self.assertIn(".case-filters{grid-template-columns:1fr}", narrow)

class BottomNavigationIcons(unittest.TestCase):
    def test_the_icons_are_not_clipped(self):
        """iPhone, Safari and Firefox: the top of the emoji icons was cut."""
        css = (ROOT / "static" / "styles.css").read_text(encoding="utf-8")
        self.assertNotIn(".bottomnav button span {", css)
        self.assertIn(".bottomnav button span:not(.navicon) {", css)
        self.assertIn(".navicon { font-size: 1.15rem; line-height: 1.3; }", css)


if __name__ == "__main__":
    unittest.main()
