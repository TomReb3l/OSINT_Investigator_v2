"""Shared helpers of the key-less research sources.

Used by :mod:`app.extra_sources` (live APIs) and :mod:`app.sanctions` (local
lists), so that every source reports itself the same way: an item carries the
provider, the module that gates it, how the provider answered and the date the
source was last verified.
"""
from __future__ import annotations

import asyncio
import re
import time
import unicodedata

from . import provider_status

# Date on which each source's endpoint and response shape were last checked
# against the live service. Shown to the investigator with the result.
LAST_VERIFIED = {
    "GLEIF": "2026-12-29",
    "TronGrid — μεταφορές USDT": "2026-12-30",
    "Bluesky API": "2026-12-29",
    "GitHub API": "2026-12-29",
    "Telegram": "2026-12-29",
    "TED": "2026-12-29",
    "OFAC SDN": "2026-12-29",
    "Λίστα ΕΕ": "2026-12-29",
    "FBI Wanted": "2026-12-30",
    "Ransomwhere": "2026-12-30",
    "Spamhaus DROP": "2026-12-30",
    "AWS / Cloudflare": "2026-12-30",
    "Λίστα ΟΗΕ": "2026-12-30",
    "Λίστα Ην. Βασιλείου": "2026-12-30",
}

# Our own minimum spacing between requests to one provider, in seconds. Each
# value stays below the provider's published limit (GLEIF: 60 per minute).
MIN_INTERVAL = {"GLEIF": 1.1, "Bluesky API": 0.2, "GitHub API": 1.0,
                "Telegram": 1.0, "TED": 1.0, "TronGrid": 1.0, "Common Crawl": 1.5}
# Earliest moment (monotonic clock) at which each provider may be called again.
_next_slot: dict[str, float] = {}


async def throttle(provider: str) -> None:
    """Wait for this provider's next free slot, and reserve it."""
    now = time.monotonic()
    slot = max(now, _next_slot.get(provider, 0.0))
    _next_slot[provider] = slot + MIN_INTERVAL.get(provider, 0.0)
    if slot > now:
        await asyncio.sleep(slot - now)


def source_item(provider: str, module: str, provider_state: str, label: str,
                value: str, **extra) -> dict:
    """Build one result item.

    ``provider_state`` is how the source answered ("success", "no-result",
    "failed", ...). An optional ``status`` in ``extra`` is what the answer says
    about the target ("found", "possible", "not-found", "unknown").
    """
    verified = LAST_VERIFIED.get(provider)
    return {"label": label, "value": value, "provider": provider,
            "module": module, "provider_status": provider_state,
            **({"verified": verified} if verified else {}), **extra}


def unanswered(provider: str, module: str, label: str, caveats: list,
               *, response=None, exc: Exception | None = None) -> dict:
    """Item for a source that failed: the result is unknown, not "not found".

    Pass either the HTTP ``response`` or the raised ``exc``.
    """
    extra = {}
    if exc is not None:
        state = provider_status.classify_exception(exc)
    else:
        state = provider_status.classify_http_status(
            response.status_code, (response.text or "")[:2000])
        extra["http_status"] = response.status_code
    caveats.append(
        f"Η πηγή «{provider}» δεν απάντησε (δίκτυο/timeout/σφάλμα υπηρεσίας) — "
        "το αντίστοιχο αποτέλεσμα είναι άγνωστο, όχι «δεν βρέθηκε». "
        "Οι έρευνες απαιτούν σύνδεση στο διαδίκτυο.")
    return source_item(provider, module, state, label,
                       "Άγνωστο — η πηγή δεν απάντησε", status="unknown",
                       **extra)


def name_key(name: str) -> str:
    """Comparable form of a name, ignoring order, case, accents and dots.

    "SAMPLEV, Ivan" equals "Ivan Samplev" and "Α.Ε." equals "ΑΕ".
    """
    text = unicodedata.normalize("NFKD", str(name or "")).casefold()
    text = "".join(c for c in text if not unicodedata.combining(c))
    return " ".join(sorted(re.findall(r"[^\W_]+", text.replace(".", ""))))
