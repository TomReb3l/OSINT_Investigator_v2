"""1.1.0/1.2.0 sources: GLEIF, Bluesky, GitHub repositories, Telegram, TED,
sanctions lists, Diavgeia tax ids, security.txt.

Recorded/synthetic responses only: no test calls a live service.
"""
import asyncio
import os
import tempfile
import unittest
from unittest import mock

import httpx

from app import (capture, deep, extra_sources as apis, i18n, lookups, modules,
                 redaction, registry, reports, sanctions, source_items)

# Synthetic list extracts in the shape of the published XML: one person with a
# weak alias and one organisation in each.
OFAC_XML = b"""<?xml version="1.0"?>
<sdnList xmlns="https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/XML">
 <publshInformation><Publish_Date>12/18/2026</Publish_Date></publshInformation>
 <sdnEntry><uid>1</uid><firstName>Ivan Testovich</firstName><lastName>SAMPLEV</lastName>
  <sdnType>Individual</sdnType><programList><program>DEMO</program></programList>
  <akaList><aka><category>weak</category><lastName>PSEUDO</lastName><firstName>Vanya</firstName></aka></akaList>
 </sdnEntry>
 <sdnEntry><uid>2</uid><lastName>EXAMPLE TRADING CO., LTD.</lastName><sdnType>Entity</sdnType>
  <programList><program>DEMO</program></programList>
  <idList><id><idType>Digital Currency Address - ETH</idType>
   <idNumber>0xABCDEF0000000000000000000000000000000001</idNumber></id></idList>
 </sdnEntry>
</sdnList>"""

EU_XML = b"""<?xml version="1.0"?>
<export xmlns="http://eu.europa.ec/fpi/fsd/export" generationDate="2026-12-16T17:00:00">
 <sanctionEntity euReferenceNumber="EU.1.1" logicalId="1">
  <regulation programme="DEMO"/><subjectType code="person"/>
  <nameAlias wholeName="Ivan Testovich Samplev" strong="true"/>
  <nameAlias wholeName="Vanya Pseudo" strong="false"/>
 </sanctionEntity>
 <sanctionEntity euReferenceNumber="EU.2.2" logicalId="2">
  <subjectType code="enterprise"/><nameAlias wholeName="Example Trading A.E." strong="true"/>
 </sanctionEntity>
</export>"""


# ------------------------------------------------------------------ fakes
class _Response:
    """The parts of an ``httpx.Response`` that the sources read."""

    def __init__(self, status, payload=None, text=""):
        self.status_code, self._payload, self.text = status, payload, text

    def json(self):
        return self._payload


class _Client:
    """Answers every GET with one response (or raises it) and records calls."""

    def __init__(self, response):
        self.response, self.calls = response, []

    async def get(self, url, **kwargs):
        self.calls.append((url, kwargs))
        if isinstance(self.response, Exception):
            raise self.response
        return self.response


class _PostClient(_Client):
    """The same for POST (TED)."""

    async def post(self, url, **kwargs):
        return await self.get(url, **kwargs)


def run(coro):
    return asyncio.run(coro)


class _Base(unittest.TestCase):
    """Every module enabled and no waiting between requests."""

    def setUp(self):
        for patcher in (mock.patch.object(modules, "allowed", lambda _m: True),
                        mock.patch.dict(source_items.MIN_INTERVAL, clear=True)):
            patcher.start()
            self.addCleanup(patcher.stop)


class _ListTestCase(_Base):
    """An empty data directory with list downloads switched off."""

    def setUp(self):
        super().setUp()
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        patcher = mock.patch.dict(os.environ, {"DATA_DIR": folder.name,
                                               "OSINT_LIST_DOWNLOADS": "false"})
        patcher.start()
        self.addCleanup(patcher.stop)
        for source in (sanctions.OFAC, sanctions.EU, sanctions.UN, sanctions.UK):
            source.reset()


# ------------------------------------------------------------ live sources
class Gleif(_Base):
    DATA = {"data": [{"id": "529900TESTLEI0000001", "attributes": {
        "lei": "529900TESTLEI0000001",
        "entity": {"legalName": {"name": "Example Holding AG"},
                   "legalAddress": {"country": "DE"}, "status": "ACTIVE",
                   "registeredAs": "HRB 0000"}}}]}

    def lookup(self, response):
        caveats = []
        return run(apis.gleif_items(_Client(response), "Example Holding AG",
                                   caveats)), caveats

    def test_found_is_possible_not_confirmed(self):
        items, caveats = self.lookup(_Response(200, self.DATA))
        self.assertEqual(items[0]["status"], "possible")
        self.assertIn("LEI 529900TESTLEI0000001", items[0]["value"])
        self.assertEqual(items[1]["value"], "DE · ACTIVE")
        self.assertEqual(items[0]["verified"], source_items.LAST_VERIFIED["GLEIF"])
        self.assertEqual(caveats, [])

    def test_empty_is_not_found(self):
        items, _ = self.lookup(_Response(200, {"data": []}))
        self.assertEqual(items[0]["status"], "not-found")

    def test_429_and_timeout_are_unknown(self):
        for response in (_Response(429), httpx.ReadTimeout("t")):
            items, caveats = self.lookup(response)
            self.assertEqual(items[0]["status"], "unknown")
            self.assertTrue(caveats)


class Bluesky(_Base):
    def lookup(self, username, response):
        client = _Client(response)
        items, _ = run(apis.bluesky_lookup(client, username, []))
        return items, client

    def test_handle_rules(self):
        self.assertEqual(apis.bluesky_handle("Alice"), "alice.bsky.social")
        self.assertEqual(apis.bluesky_handle("alice.example.org"),
                         "alice.example.org")
        self.assertIsNone(apis.bluesky_handle("alice_example"))

    def test_statuses(self):
        found, _ = self.lookup("alice", _Response(200, {"displayName": "A"}))
        self.assertEqual(found[0]["status"], "found")
        missing, _ = self.lookup("alice", _Response(
            400, text='{"message":"Profile not found"}'))
        self.assertEqual(missing[0]["status"], "not-found")
        other, _ = self.lookup("alice", _Response(400, text="bad request"))
        self.assertEqual(other[0]["status"], "unknown")

    def test_invalid_handle_makes_no_request(self):
        items, client = self.lookup("a_b", _Response(200, {}))
        self.assertEqual((items, client.calls), ([], []))


class GitHubRepos(_Base):
    def test_summary_and_rate_limit(self):
        repos = [{"name": "tool", "language": "Python",
                  "pushed_at": "2026-01-02T03:04:05Z", "fork": True}]
        items = run(apis.github_repo_items(_Client(_Response(200, repos)),
                                          "alice", []))
        self.assertEqual(items[0]["value"], "tool (Python, 2026-01-02, fork)")
        items = run(apis.github_repo_items(_Client(_Response(403)), "alice", []))
        self.assertEqual(items[0]["status"], "unknown")


# --------------------------------------------------------- sanctions lists
class Ofac(_ListTestCase):
    def install(self):
        path = sanctions.OFAC.path()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(OFAC_XML)

    def check(self, **kwargs):
        caveats = []
        return run(sanctions.list_items(sanctions.OFAC, caveats, **kwargs)), caveats

    def test_person_any_order_is_only_possible(self):
        self.install()
        items, caveats = self.check(names=["Samplev Ivan Testovich"], person=True)
        self.assertEqual(items[0]["status"], "possible")
        self.assertEqual(items[0]["value"], "Ivan Testovich SAMPLEV · uid 1")
        self.assertNotIn("uid", items[1]["value"])
        self.assertTrue(caveats)

    def test_partial_single_word_and_wrong_type_do_not_match(self):
        self.install()
        for kwargs in ({"names": ["Ivan Samplev"], "person": True},
                       {"names": ["Samplev"], "person": True},
                       {"names": ["Example Trading Co Ltd"], "person": True}):
            items, _ = self.check(**kwargs)
            self.assertEqual(items[0]["status"], "not-found", kwargs)

    def test_company_and_wallet(self):
        self.install()
        items, _ = self.check(names=["Example Trading Co Ltd"])
        self.assertEqual(items[0]["status"], "possible")
        items, _ = self.check(
            wallet="0xabcdef0000000000000000000000000000000001")
        self.assertEqual(items[0]["status"], "found")
        self.assertIn("ETH", items[1]["value"])

    def test_no_list_and_downloads_off_is_skipped(self):
        items, _ = self.check(names=["Anyone Else"])
        self.assertEqual(items[0]["provider_status"], "skipped")
        self.assertEqual(items[0]["status"], "unknown")

    def test_failed_download_is_unknown(self):
        async def boom(_path):
            raise httpx.ConnectError("down")
        with mock.patch.dict(os.environ, {"OSINT_LIST_DOWNLOADS": "true"}), \
                mock.patch.object(sanctions.OFAC, "download", boom):
            items, caveats = self.check(names=["Anyone Else"])
        self.assertEqual(items[0]["status"], "unknown")
        self.assertTrue(caveats)

    def test_broken_document_is_not_a_clean_result(self):
        path = sanctions.OFAC.path()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("<html>maintenance</html>")
        items, _ = self.check(names=["Anyone Else"])
        self.assertEqual(items[0]["status"], "unknown")


class EuList(_ListTestCase):
    def check(self, **kwargs):
        sanctions.EU.path().parent.mkdir(parents=True, exist_ok=True)
        sanctions.EU.path().write_bytes(EU_XML)
        return run(sanctions.list_items(sanctions.EU, [], **kwargs))

    def test_person_weak_alias_and_company(self):
        items = self.check(names=["Samplev Ivan Testovich"], person=True)
        self.assertEqual(items[0]["status"], "possible")
        self.assertEqual(items[0]["value"], "Ivan Testovich Samplev · EU.1.1")
        items = self.check(names=["Pseudo Vanya"], person=True)
        self.assertIn("ασθενές ψευδώνυμο", items[1]["value"])
        items = self.check(names=["Example Trading AE"])
        self.assertEqual(items[0]["status"], "possible")
        items = self.check(names=["Example Trading AE"], person=True)
        self.assertEqual(items[0]["status"], "not-found")


class UnAndUkLists(_ListTestCase):
    UN_XML = b"""<?xml version="1.0"?>
<CONSOLIDATED_LIST dateGenerated="2026-12-30T00:00:00Z"><INDIVIDUALS><INDIVIDUAL>
<DATAID>1</DATAID><FIRST_NAME>IVAN</FIRST_NAME><SECOND_NAME>SAMPLEV</SECOND_NAME>
<UN_LIST_TYPE>Test</UN_LIST_TYPE><REFERENCE_NUMBER>TSi.001</REFERENCE_NUMBER>
<INDIVIDUAL_ALIAS><QUALITY>Low</QUALITY><ALIAS_NAME>Pseudo Vanya</ALIAS_NAME></INDIVIDUAL_ALIAS>
<INDIVIDUAL_ALIAS><QUALITY/><ALIAS_NAME/></INDIVIDUAL_ALIAS>
</INDIVIDUAL></INDIVIDUALS><ENTITIES><ENTITY>
<DATAID>2</DATAID><FIRST_NAME>EXAMPLE TRADING LTD</FIRST_NAME>
<REFERENCE_NUMBER>TSe.001</REFERENCE_NUMBER>
</ENTITY></ENTITIES></CONSOLIDATED_LIST>"""
    UK_CSV = ("Report Date: 30-Dec-2026\n"
              "Unique ID,Name 6,Name 1,Name type,Alias strength,"
              "Regime Name,Designation Type\n"
              "TST0001,SAMPLEV,Ivan,Primary Name,,Test regime,Individual\n"
              "TST0001,VANYA,Pseudo,Alias,Low quality a.k.a,Test regime,Individual\n"
              "TST0001,SAMPLEV,Ivan,Primary Name,,Test regime,Individual\n"
              "TST0002,EXAMPLE TRADING LTD,,Primary name,,Test regime,Entity\n")

    def check(self, source, content, **kwargs):
        source.path().parent.mkdir(parents=True, exist_ok=True)
        source.path().write_bytes(content)
        return run(sanctions.list_items(source, [], **kwargs))

    def test_both_lists_match_names_as_possible(self):
        for source, content, ref in (
                (sanctions.UN, self.UN_XML, "TSi.001"),
                (sanctions.UK, self.UK_CSV.encode("utf-8-sig"), "TST0001")):
            items = self.check(source, content, names=["Samplev Ivan"],
                               person=True)
            self.assertEqual(len(items), 2, source.module)
            self.assertEqual(items[0]["status"], "possible")
            self.assertIn(ref, items[0]["value"])
            items = self.check(source, content, names=["Pseudo Vanya"],
                               person=True)
            self.assertIn("ασθενές ψευδώνυμο", items[1]["value"])
            items = self.check(source, content, names=["Example Trading Ltd"])
            self.assertEqual(items[0]["status"], "possible")
            items = self.check(source, content, names=["Nobody Else"])
            self.assertEqual(items[0]["status"], "not-found")

    def test_wrong_document_is_unknown(self):
        for source in (sanctions.UN, sanctions.UK):
            items = self.check(source, b"<html>maintenance</html>",
                               names=["Anyone Else"])
            self.assertEqual(items[0]["status"], "unknown", source.module)


class Ted(_Base):
    def test_same_and_similar_winner_name(self):
        data = {"totalNoticeCount": 2, "notices": [
            {"publication-number": "1-2026", "publication-date": "2026-01-02+01:00",
             "buyer-name": {"ell": ["Δήμος"]}, "winner-name": {"deu": ["Example AG"]}},
            {"publication-number": "2-2026", "winner-name": {"deu": ["Example AG Nord"]}}]}
        client = _PostClient(_Response(200, data))
        items = run(apis.ted_items(client, 'Example "AG"', []))
        self.assertIn("ίδια", items[1]["label"])
        self.assertIn("παρόμοια", items[2]["label"])
        query = client.calls[0][1]["json"]["query"]
        self.assertEqual(query.count('"'), 2)
        items = run(apis.ted_items(_PostClient(_Response(503)), "Example AG", []))
        self.assertEqual(items[0]["status"], "unknown")


class Telegram(_Base):
    PAGE = ('<div class="tgme_channel_info_header_title"><span>Demo</span></div>'
            '<span class="counter_value">12</span> <span class="counter_type">'
            'subscribers</span><div class="tgme_channel_info_description">a<br/>b</div>')

    def lookup(self, response):
        items, _ = run(apis.telegram_lookup(_Client(response), "demochannel", []))
        return items[0]

    def test_statuses(self):
        found = self.lookup(_Response(200, text=self.PAGE))
        self.assertEqual(found["value"], "Demo · a b · συνδρομητές 12")
        self.assertEqual(self.lookup(_Response(302))["status"], "not-found")
        self.assertEqual(self.lookup(_Response(200, text="<html/>"))["status"],
                         "unknown")
        self.assertEqual(self.lookup(_Response(429))["status"], "unknown")


# ------------------------------------------------------------ other pivots
class DiavgeiaTaxids(unittest.TestCase):
    def test_only_exact_name_with_valid_number(self):
        data = {"decisions": [{"extraFieldValues": {
            "sponsor": [{"sponsorAFMName": {"name": "ΔΟΚΙΜΗ Α.Ε.", "afm": "090000045"}},
                        {"sponsorAFMName": {"name": "ΑΛΛΗ ΑΕ", "afm": "090165560"}}],
            "person": [{"name": "Δοκιμή ΑΕ", "afm": "123"}]}}]}
        self.assertEqual(registry.diavgeia_taxids(data, "δοκιμη αε"),
                         ["090000045"])


class SecurityTxtAndSan(unittest.TestCase):
    def fetch(self, status, body):
        async def fake(_url):
            return {"status_code": status, "html_text": body}
        with mock.patch.object(capture, "fetch_url", fake):
            return run(deep.security_txt_item("example.org"))

    def test_security_txt(self):
        ok = self.fetch(200, "# x\nContact: mailto:sec@example.org\n")
        self.assertEqual(ok["provider_status"], "success")
        for status, body in ((200, "<html>home</html>"), (404, "")):
            self.assertEqual(self.fetch(status, body)["provider_status"],
                             "no-result")
        self.assertEqual(self.fetch(500, "")["status"], "unknown")

    def test_san_pivots(self):
        entities = [{"type": "domain", "value": "www.example.org"}]
        deep.add_san_pivots(entities, [
            "example.org", "*.example.org", "www.example.org",
            "mail.example.org"], "example.org")
        self.assertEqual([e["value"] for e in entities],
                         ["www.example.org", "mail.example.org"])


# ----------------------------------------------- reports, status, exports
class WrappedPlaceholderInPdf(unittest.TestCase):
    """A long host name can push "/[removed]" across a PDF line break, which
    must not read as a surviving URL path and block the export."""

    def test_strict_pdf_at_any_line_position(self):
        case = {"title": "Demo", "status": "ανοικτή", "created_at": "",
                "created_by": "tester"}
        items = [{"label": "OFAC SDN — programme & match type",
                  "value": "DPRK3 · " + "x " * pad + "address on the list",
                  "url": "https://sanctionssearch.ofac.treas.gov/Details.aspx?id=1"}
                 for pad in range(0, 60)]
        investigation = {
            "id": 1, "type": "wallet", "target": "demo", "created_at": "",
            "investigator": "tester",
            "result": {"type": "wallet", "target": "demo", "summary": "demo",
                       "sections": [{"title": "OFAC", "items": items,
                                     "links": []}],
                       "caveats": [], "sources": []}}
        pdf = reports.report_pdf(case, [investigation], [], [], lang="en",
                                 protection="strict")
        self.assertTrue(pdf.startswith(b"%PDF"))


class StatusRow(unittest.TestCase):
    def test_row_carries_the_verification_date(self):
        item = source_items.source_item("GLEIF", "gleif", "success", "l", "v")
        rows = lookups._source_status(
            {"sections": [{"title": "t", "items": [item]}]})
        self.assertEqual([(r["name"], r["status"]) for r in rows],
                         [("GLEIF", "success")])
        self.assertEqual(rows[0]["verified"], source_items.LAST_VERIFIED["GLEIF"])


class ProtectedExportsAndEnglish(unittest.TestCase):
    def test_listed_and_legal_names_are_masked(self):
        for label in ("OFAC SDN — όνομα στη λίστα", "OFAC SDN — listed name",
                      "GLEIF — νομική επωνυμία & LEI",
                      "GLEIF — legal name & LEI"):
            for mode in ("partial", "strict"):
                out = redaction.redact_value(
                    {"label": label, "value": "Ivan Testovich SAMPLEV"}, mode)
                value = out[0]["value"] if isinstance(out, tuple) else out["value"]
                self.assertNotIn("SAMPLEV", value, (label, mode))

    def test_new_modules_and_labels_have_english(self):
        for module_id in ("gleif", "ofac"):
            self.assertIn(module_id, modules.MODULE_BY_ID)
        self.assertEqual(
            i18n.translate_text("OFAC SDN — όνομα στη λίστα", "en"),
            "OFAC SDN — listed name")
        self.assertEqual(
            i18n.translate_text("διεύθυνση ETH στη λίστα", "en"),
            "ETH address on the list")


if __name__ == "__main__":
    unittest.main()
