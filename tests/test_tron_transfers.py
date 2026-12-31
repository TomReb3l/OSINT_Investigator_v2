"""USDT transfers of a TRON address, and masking of non-BTC/ETH addresses."""
import asyncio
import unittest
from unittest import mock

from app import i18n, lookups, source_items, tron
from app.redaction import redact_value

# The token contract and a second valid address; public chain constants.
WALLET = tron.USDT_CONTRACT
OTHER = "TGGqeccqVHN19h2fc8fX8DfewpmkJofkHv"
TXID = "ab" * 32


def row(sender=OTHER, receiver=WALLET, value="4000000000", **over) -> dict:
    return {"from": sender, "to": receiver, "value": value,
            "block_timestamp": 1798639827000, "transaction_id": TXID,
            "token_info": {"decimals": 6}, **over}


def ask(answer, caveats=None):
    """Run the source against a recorded answer (or a raised error)."""
    async def fetch(url):
        assert tron.USDT_CONTRACT in url and "only_confirmed=true" in url
        if isinstance(answer, Exception):
            raise answer
        return answer

    with mock.patch.object(source_items, "throttle", mock.AsyncMock()):
        return asyncio.run(tron.usdt_transfers(
            fetch, WALLET, lambda a: lookups.classify_wallet(a) == "trx",
            [] if caveats is None else caveats))


class Transfers(unittest.TestCase):
    def test_direction_amount_time_and_counterparty(self):
        items, state = ask({"data": [
            row(), row(sender=WALLET, receiver=OTHER, value="1500000")]})
        self.assertEqual(state, "success")
        self.assertEqual(items[0]["label"], "Εισερχόμενη μεταφορά USDT")
        self.assertIn("· 4000.00 USDT · από " + OTHER, items[0]["value"])
        self.assertIn("UTC", items[0]["value"])
        self.assertEqual(items[1]["label"], "Εξερχόμενη μεταφορά USDT")
        self.assertIn("· 1.50 USDT · προς " + OTHER, items[1]["value"])
        self.assertTrue(items[0]["url"].endswith(TXID))

    def test_no_transfers_is_not_found(self):
        items, state = ask({"data": []})
        self.assertEqual((state, items[0]["status"]),
                         ("no-result", "not-found"))

    def test_a_source_that_does_not_answer_is_unknown(self):
        caveats = []
        items, state = ask(TimeoutError(), caveats)
        self.assertEqual(items[0]["status"], "unknown")
        self.assertNotEqual(state, "no-result")
        self.assertTrue(caveats)

    def test_unreadable_answers_are_unknown(self):
        for answer in ({"oops": 1}, {"data": "x"}, {"data": [{"from": "x"}]}):
            items, _state = ask(answer)
            self.assertEqual(items[0]["status"], "unknown", answer)

    def test_english_wording(self):
        items, _state = ask({"data": [row()]})
        shown = i18n.translate_text(items[0]["value"], "en")
        self.assertIn("· from " + OTHER, shown)
        self.assertEqual(i18n.translate_text(items[0]["label"], "en"),
                         "Incoming USDT transfer")


class OtherChainAddressesInProtectedExports(unittest.TestCase):
    """A counterparty in free text left a strict export as it was."""

    def test_checksummed_addresses_are_masked(self):
        value = {"notes": [f"από {OTHER}", f"file_{OTHER}_v2"]}
        for mode in ("partial", "strict"):
            shown, _meta = redact_value(value, mode)
            self.assertNotIn(OTHER, " ".join(shown["notes"]), mode)

    def test_look_alikes_are_left_alone(self):
        text = "TGGqeccqVHN19h2fc8fX8DfewpmkJofkHx"  # wrong checksum
        shown, _meta = redact_value({"notes": [text]}, "strict")
        self.assertEqual(shown["notes"], [text])


if __name__ == "__main__":
    unittest.main()
