"""Domains that look like the one under investigation and resolve in DNS.

Only DNS queries are made; the lookalike sites are never contacted. A domain
that resolves is not evidence of abuse — many are harmless or belong to the
same owner — so each hit is only "possible".
"""
from __future__ import annotations

import asyncio

from . import modules
from .source_items import source_item

PROVIDER = "DNS παρόμοια domains"
MODULE = "lookalikes"
MAX_CANDIDATES = 80
CONCURRENCY = 8
_SWAP_TLDS = ("com", "net", "org", "eu", "gr", "info", "co", "online")
_LOOKS_LIKE = {"o": "0", "0": "o", "l": "1", "1": "l", "i": "1", "e": "3",
               "a": "4", "s": "5", "m": "rn", "w": "vv"}


def candidates(domain: str) -> list[str]:
    """Typo and look-alike variants of the first label, most likely first."""
    name, _, suffix = domain.partition(".")
    if len(name) < 3 or not suffix or name.startswith("xn--"):
        return []
    positions = range(len(name))
    names = [
        # look-alike characters, dropped, swapped, doubled and split letters
        *(name[:i] + _LOOKS_LIKE[c] + name[i + 1:]
          for i, c in enumerate(name) if c in _LOOKS_LIKE),
        *(name[:i] + name[i + 1:] for i in positions),
        *(name[:i] + name[i + 1] + name[i] + name[i + 2:]
          for i in range(len(name) - 1)),
        *(name[:i] + name[i] + name[i:] for i in positions),
        *(name[:i] + "-" + name[i:] for i in range(1, len(name))),
    ]
    variants = [f"{name}.{tld}" for tld in _SWAP_TLDS]
    variants += [f"{n}.{suffix}" for n in names
                 if n and not n.startswith("-") and not n.endswith("-")
                 and "--" not in n]
    return [v for v in dict.fromkeys(variants) if v != domain][:MAX_CANDIDATES]


async def lookalike_items(domain: str, resolve) -> list[dict]:
    """Which variants have an address record?

    ``resolve(name, record_type)`` returns ``(records, provider_status)``.
    """
    names = candidates(domain)
    if not names or not modules.allowed(MODULE):
        return []
    limit = asyncio.Semaphore(CONCURRENCY)

    async def check(name: str):
        async with limit:
            return name, *await resolve(name, "A")

    answers = await asyncio.gather(*(check(n) for n in names))
    if all(state == "skipped" for _name, _records, state in answers):
        return [source_item(PROVIDER, MODULE, "skipped", "Παρόμοια domains",
                            "Παραλείφθηκε — οι έλεγχοι DNS είναι "
                            "απενεργοποιημένοι", status="unknown")]
    hits = [(name, records) for name, records, _state in answers if records]
    failed = sum(state not in ("success", "no-result")
                 for _name, _records, state in answers)
    state = ("partial" if failed and failed < len(names)
             else "unavailable" if failed else "success")
    items = [source_item(PROVIDER, MODULE, state,
                         "Πιθανό παραπλανητικό: παρόμοιο domain στο DNS",
                         f"{name} · {records[0]}", status="possible")
             for name, records in hits]
    if failed:
        items.append(source_item(
            PROVIDER, MODULE, state, "Παρόμοια domains — χωρίς απάντηση",
            f"{failed} από {len(names)} ονόματα", status="unknown"))
    elif not hits:
        items.append(source_item(
            PROVIDER, MODULE, "no-result", "Παρόμοια domains",
            f"Κανένα από τα {len(names)} ονόματα που δοκιμάστηκαν δεν απαντά",
            status="not-found"))
    return items
