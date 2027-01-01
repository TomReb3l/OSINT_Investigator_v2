"""v2.22.0 search-type cards + findings-only result page."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
JS = (ROOT / "static" / "app.js").read_text(encoding="utf-8")
HTML = (ROOT / "static" / "index.html").read_text(encoding="utf-8")
CSS = (ROOT / "static" / "styles.css").read_text(encoding="utf-8")

CARD_IDS = ["phone", "email", "username", "domain", "person",
            "vehicle", "crypto", "file", "darkweb"]


class TestSearchCards(unittest.TestCase):
    def test_cards_container_and_ids(self):
        self.assertIn('id="search-cards"', HTML)
        self.assertIn('id="search-card-detail"', HTML)
        self.assertIn('data-i18n="cards_title"', HTML)
        for cid in ["all"] + CARD_IDS:
            self.assertIn(f'id: "{cid}"', JS)
        self.assertIn("function renderSearchCards()", JS)
        self.assertIn("function selectSearchCard(", JS)
        # selecting adapts type + placeholder; paste-anything (all) resets
        self.assertIn("explicitType = c.type", JS)
        self.assertIn("card_${c.id}_ph", JS)
        # file card opens bulk/image tab
        self.assertIn('activateCaseTab("bulk", true)', JS)

    def test_card_i18n_el_en(self):
        for cid in CARD_IDS:
            for suffix in ("title", "what", "find", "sources", "limits",
                           "next", "ph"):
                key = f"card_{cid}_{suffix}"
                self.assertEqual(JS.count(f"    {key}:"), 2, key)
        for key in ("cards_title", "cards_hint", "card_all", "card_what",
                    "card_find", "card_sources", "card_limits", "card_next",
                    "card_example", "tech_details", "manual_step",
                    "step_label"):
            self.assertEqual(JS.count(f"    {key}:"), 2, key)

    def test_card_limits_wording(self):
        # carrier != current, wallet/email/username != identity, darkweb
        self.assertIn("ΔΕΝ εγγυάται τρέχοντα πάροχο", JS)
        self.assertIn("foritotita.gr", JS)
        self.assertIn("Wallet ≠ ταυτότητα", JS)
        self.assertIn("Email ≠ ταυτότητα", JS)
        self.assertIn("Ίδιο username ≠ ίδιο πρόσωπο", JS)
        self.assertIn("Δεν ανοίγουμε .onion", JS)

    def test_cards_css_responsive(self):
        self.assertIn(".search-cards{", CSS)
        self.assertIn(".search-card-btn.active", CSS)
        self.assertIn("grid-template-columns:repeat(3,1fr)", CSS)


class TestFindingsOnlyResult(unittest.TestCase):
    def test_result_order(self):
        ret = JS[JS.index('class="invitem result-findings"'):]
        order = ["${whatFound}", "${whatNext}", "${darkwebSections}",
                 "${detailsBox}", "${quickBox}", "${sharePanel}",
                 "${resultActions}", 'class="more-actions"']
        positions = [ret.index(x) for x in order]
        self.assertEqual(positions, sorted(positions))

    def test_numbered_steps_unified(self):
        self.assertIn('class="next-steps-list"', JS)
        self.assertIn("next-step-num", JS)
        self.assertIn("step_label", JS)
        self.assertIn("[...stepItems, ...ephemeralStepItems, ...pivotStepItems]", JS)

    def test_details_and_manual_closed(self):
        self.assertIn('<details class="details-box"><summary>', JS)
        self.assertIn('<details class="manual-flow"><summary>', JS)
        self.assertNotIn('<details class="details-box" open', JS)
        self.assertNotIn('<details class="manual-flow" open', JS)
        # finding sections themselves stay closed details
        self.assertIn('<details class="finding-section">', JS)

    def test_tech_metadata_collapsed(self):
        # SHA/id/date/user only inside tech-meta within more-actions
        tech = JS.index('class="tech-meta muted"')
        sha = JS.index("SHA-256: ${esc(inv.sha256)}")
        self.assertGreater(sha, tech)
        self.assertIn('t("tech_details")', JS)
        # no visible reporthead/meta above what-found any more
        ret = JS[JS.index('class="invitem result-findings"'):]
        head = ret[:ret.index("${whatFound}")]
        self.assertNotIn("SHA-256", head)
        self.assertNotIn("created_by", head)
        self.assertNotIn("[${inv.id}]", head)

    def test_darkweb_still_separate(self):
        self.assertIn('x.kind === "darkweb"', JS)
        self.assertIn('x.kind !== "darkweb"', JS)
        self.assertIn('class="darkweb-section"', JS)


class TestGuideAndVersion(unittest.TestCase):
    def test_guide_section_parity(self):
        from app import guide
        el, en = guide.guide_view("el"), guide.guide_view("en")
        self.assertEqual(len(el["sections"]), 39)  # +public-lists, privacy, licence-ai v1.9.15
        self.assertIn("search-cards", [s["id"] for s in el["sections"]])
        self.assertEqual([s["id"] for s in el["sections"]],
                         [s["id"] for s in en["sections"]])
        for a, b in zip(el["sections"], en["sections"]):
            self.assertEqual([x["type"] for x in a["blocks"]],
                             [x["type"] for x in b["blocks"]], a["id"])

    def test_version_docs(self):
        from app.paths import VERSION
        self.assertEqual(VERSION, "1.9.15")
        self.assertIn("Version 1.9.15",
                      (ROOT / "README.md").read_text(encoding="utf-8"))
        self.assertIn("## 1.9.15",
                      (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"))
        wf = (ROOT / ".github" / "workflows" / "build-local.yml").read_text(
            encoding="utf-8")
        self.assertIn("tools/release_tools.py preflight", wf)  # BUILD-004 shared naming
        self.assertIn("tools/release_tools.py smoke", wf)  # BUILD-002 strict smoke

    def test_presentation_guide(self):
        guide_path = ROOT.parent / "osint-epe-pack" / "PRESENTATION_GUIDE_EL.md"
        if not guide_path.exists():
            self.skipTest("presentation guide is a separate deliverable")
        text = guide_path.read_text(encoding="utf-8")
        for needle in ("+1 202-555-0123", "demo@example.com",
                       "example.com", "foritotita", "carrier",
                       "wallet", "username", "DEMO"):
            self.assertIn(needle, text)
        # no real-looking Greek mobile in the guide
        self.assertIsNone(re.search(r"\b69\d{8}\b", text))


if __name__ == "__main__":
    unittest.main()
