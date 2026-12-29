"""FIX-25: Ethereum wallet transactions must be parsed and returned.

The parsing lines were once indented under the "oversized" raise, so the
function returned None and the caller failed while unpacking it.
"""
import asyncio
import unittest
from unittest import mock

from app import deep


class _Response:
    content = b"{}"

    def raise_for_status(self):
        pass

    def json(self):
        return {"items": [{"timestamp": "2025-01-01T00:00:00Z",
                           "from": {"hash": "0xaaa"},
                           "to": {"hash": "0xbbb"}}]}


class _Client:
    def __init__(self, *args, **kwargs):
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return False

    async def get(self, url):
        return _Response()


class EthWalletTransactions(unittest.TestCase):
    def test_returns_items_and_counterparties(self):
        with mock.patch.object(deep.httpx, "AsyncClient", _Client), \
                mock.patch.object(deep.modules, "allowed", lambda _m: True):
            items, top = asyncio.run(
                deep.wallet_tx_items("eth", "0xaaa", []))
        self.assertEqual(top, ["0xbbb"])
        self.assertTrue(items)
        self.assertTrue(all(i["provider"] == "Blockscout" for i in items))


if __name__ == "__main__":
    unittest.main()
