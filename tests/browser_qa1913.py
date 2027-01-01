"""Run manually with Playwright and Chromium against a disposable local instance."""
import shutil
import sys

from playwright.sync_api import sync_playwright


def check(page, base):
    submissions = []

    def investigate(route):
        submissions.append(route.request.post_data_json["target"])
        route.fulfill(status=400, json={"detail": "synthetic stop"})

    page.route("**/api/investigate", investigate)
    page.route("**/api/connectivity*", lambda r: r.fulfill(json={"online": True}))
    page.goto(base, wait_until="networkidle")
    page.locator("#welcomelater").click()
    for lang in ("en", "el"):
        page.evaluate("lang => setLang(lang)", lang)
        target = page.locator("#target")
        target.fill("Synthetic " + lang)
        with page.expect_response("**/api/investigate"):
            target.press("Enter")
        assert submissions[-1] == "Synthetic " + lang
    assert len(submissions) == 2

    page.evaluate("""() => {
        const input = document.getElementById('case_filter_tag');
        input.value = 'DEMO';
        input.dispatchEvent(new Event('change'));
    }""")
    with page.expect_request(lambda r: r.url.endswith("/api/cases")):
        page.evaluate("""() => {
            const input = document.getElementById('case_filter_tag');
            input.value = '';
            input.dispatchEvent(new Event('input'));
        }""")

    row = dict(kind="shared_entity", confidence="πιθανό", cross_case=False,
               entities=[dict(type="phone", value="2533662026")],
               evidence=[dict(investigation_id=1, type="company", target="Siemens",
                              created_at="", via="extracted")],
               explanation_el="Πιθανή συσχέτιση", explanation_en="Probable match")
    page.route("**/api/cases/*/correlations*", lambda r: r.fulfill(json=dict(
        count=1, correlations=[row])))
    page.evaluate("activeCaseId = 1")
    for lang in ("el", "en", "el"):
        page.evaluate("lang => setLang(lang)", lang)
        page.evaluate("loadCorrelationsTab()")
        text = page.locator("#correlations-tab").text_content()
        assert "Siemens" in text
        assert ("Κοινή οντότητα" if lang == "el" else "shared entity") in text
        assert ("Εξαγωγή από κείμενο" if lang == "el" else "extracted") in text
        assert page.evaluate('roleLabel("investigator")') == (
            "Ερευνητής" if lang == "el" else "investigator")


if __name__ == "__main__":
    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=shutil.which("chromium"))
        check(browser.new_page(service_workers="block"), sys.argv[1])
        browser.close()
