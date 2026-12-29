"""Internet connectivity check.

The app runs locally, but every research source needs the internet. This
module probes a few fixed, public endpoints (never investigation targets)
with a short timeout so the UI can honestly show online/offline. Local data
(cases, notes, reports, stored evidence) works regardless.
"""
from __future__ import annotations

import asyncio
import time

import httpx

from . import i18n
from .db import utcnow
from .paths import VERSION, http_client_kwargs

# Fixed public endpoints — deliberately unrelated to any research target.
ENDPOINTS = (
    ("DNS-over-HTTPS (dns.google)",
     "https://dns.google/resolve?name=example.com&type=A"),
    ("RDAP (rdap.org)", "https://rdap.org/domain/example.com"),
)
TIMEOUT = httpx.Timeout(4.0, connect=3.0)
CACHE_SECONDS = 15.0

_cache: dict = {"at": 0.0, "result": None}


# Internet reachability check.
async def _probe(client: httpx.AsyncClient, name: str, url: str) -> dict:
    try:
        r = await client.get(url, follow_redirects=True)
        # Any HTTP answer (even 4xx) proves reachability of the internet.
        return {"name": name, "ok": r.status_code < 500,
                "status_code": r.status_code, "error": ""}
    except Exception as e:  # DNS failure, timeout, no route, TLS, ...
        return {"name": name, "ok": False, "status_code": None,
                "error": type(e).__name__}


async def check_connectivity(transport: httpx.AsyncBaseTransport | None = None,
                             force: bool = False, lang: str = "el") -> dict:
    """Return {online, checked_at, endpoints[], message}. Cached ~15 s.

    The cache holds the Greek message; translation happens on the way
    out so both languages share one probe result.
    """
    lang = i18n.normalize_lang(lang)
    now = time.monotonic()
    if not force and transport is None and _cache["result"] is not None \
            and now - _cache["at"] < CACHE_SECONDS:
        cached = dict(_cache["result"])
        cached["message"] = i18n.translate_text(cached["message"], lang)
        cached["lang"] = lang
        return cached
    async with httpx.AsyncClient(
            timeout=TIMEOUT, transport=transport,
            **({} if transport is not None else http_client_kwargs()),
            headers={"User-Agent": f"OSINT-Investigator/{VERSION} (connectivity check)"}
    ) as client:
        endpoints = list(await asyncio.gather(
            *[_probe(client, name, url) for name, url in ENDPOINTS]))
    online = any(e["ok"] for e in endpoints)
    result = {
        "online": online,
        "checked_at": utcnow(),
        "endpoints": endpoints,
        "message": (
            "Συνδεδεμένο στο διαδίκτυο — οι πηγές έρευνας είναι διαθέσιμες."
            if online else
            "Χωρίς σύνδεση στο διαδίκτυο. Οι έρευνες και οι πηγές απαιτούν "
            "διαδίκτυο· οι υποθέσεις, οι σημειώσεις, οι αναφορές και το "
            "αποθηκευμένο υλικό παραμένουν διαθέσιμα τοπικά."
        ),
    }
    if transport is None:
        _cache.update(at=now, result=dict(result))
    result["message"] = i18n.translate_text(result["message"], lang)
    result["lang"] = lang
    return result
