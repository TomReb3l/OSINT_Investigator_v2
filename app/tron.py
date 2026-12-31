"""Recent USDT (TRC20) transfers of a TRON address, from the public TronGrid API.

Only the official USDT contract is read: anyone can issue a token that calls
itself "USDT", and spam tokens of that kind are sent to busy addresses.
A transfer shows that value moved between two addresses, never who holds them.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Awaitable, Callable
from urllib.parse import quote

from . import source_items

PROVIDER = "TronGrid — μεταφορές USDT"
MODULE = "wallet_chain"
USDT_CONTRACT = "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"
MAX_TRANSFERS = 10
_URL = ("https://api.trongrid.io/v1/accounts/{address}/transactions/trc20"
        "?only_confirmed=true&limit={limit}&contract_address={contract}")


def _transfer_item(row: dict, address: str,
                   is_address: Callable[[str], bool]) -> dict | None:
    """One result row, or None when the answer's row is not usable."""
    try:
        sender, receiver = str(row["from"]), str(row["to"])
        amount = int(row["value"]) / 10 ** int(row["token_info"]["decimals"])
        moment = datetime.fromtimestamp(int(row["block_timestamp"]) / 1000,
                                        tz=timezone.utc)
        transaction = str(row["transaction_id"])
    except (KeyError, TypeError, ValueError, OverflowError, OSError):
        return None
    outgoing = sender == address
    other = receiver if outgoing else sender
    if not is_address(other) or not transaction.isalnum():
        return None
    return source_items.source_item(
        PROVIDER, MODULE, "success",
        "Εξερχόμενη μεταφορά USDT" if outgoing else "Εισερχόμενη μεταφορά USDT",
        f"{moment:%Y-%m-%d %H:%M} UTC · {amount:.2f} USDT · "
        f"{'προς' if outgoing else 'από'} {other}",
        url=f"https://tronscan.org/#/transaction/{transaction}")


async def usdt_transfers(
        fetch_json: Callable[[str], Awaitable[dict]], address: str,
        is_address: Callable[[str], bool],
        caveats: list) -> tuple[list[dict], str]:
    """``(result rows, how the source answered)`` for one address.

    A source that does not answer gives one "unknown" row, never "none".
    """
    url = _URL.format(address=quote(address), limit=MAX_TRANSFERS,
                      contract=USDT_CONTRACT)
    try:
        await source_items.throttle("TronGrid")
        data = await fetch_json(url)
        rows = data["data"]
        if not isinstance(rows, list):
            raise ValueError("unexpected answer")
    except Exception as exc:
        item = source_items.unanswered(PROVIDER, MODULE, "Μεταφορές USDT",
                                       caveats, exc=exc)
        return [item], item["provider_status"]
    items = [item for row in rows[:MAX_TRANSFERS]
             if (item := _transfer_item(row, address, is_address))]
    if items:
        return items, "success"
    if rows:
        # The source answered with rows none of which can be read.
        return [source_items.source_item(
            PROVIDER, MODULE, "failed", "Μεταφορές USDT",
            "Άγνωστο — μη αναμενόμενη μορφή απάντησης",
            status="unknown")], "failed"
    return [source_items.source_item(
        PROVIDER, MODULE, "no-result", "Μεταφορές USDT",
        "Η πηγή δεν επέστρεψε επιβεβαιωμένες μεταφορές USDT",
        status="not-found")], "no-result"
