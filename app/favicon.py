"""Favicon fingerprint of a website.

Sites built from the same kit, or run by the same operator, often serve the
same icon. Shodan indexes icons by the MurmurHash3 of their base64 form, so
that number is a ready pivot to other hosts. A shared icon is a lead, never
proof of a common owner.
"""
from __future__ import annotations

import base64
import hashlib

import httpx

from . import provider_status
from .paths import VERSION, http_client_kwargs, proxy_from_env

PROVIDER = "Favicon"
MAX_BYTES = 512 * 1024
_MASK = 0xFFFFFFFF


def _rotate(value: int, bits: int) -> int:
    return ((value << bits) | (value >> (32 - bits))) & _MASK


def _mix(block: int) -> int:
    return (_rotate((block * 0xCC9E2D51) & _MASK, 15) * 0x1B873593) & _MASK


def murmur3_32(data: bytes) -> int:
    """MurmurHash3 (x86, 32 bit, seed 0) as a signed integer, like ``mmh3``."""
    result = 0
    blocks = len(data) // 4 * 4
    for start in range(0, blocks, 4):
        result ^= _mix(int.from_bytes(data[start:start + 4], "little"))
        result = (_rotate(result, 13) * 5 + 0xE6546B64) & _MASK
    if len(data) > blocks:
        result ^= _mix(int.from_bytes(data[blocks:], "little"))
    result ^= len(data)
    result = ((result ^ (result >> 16)) * 0x85EBCA6B) & _MASK
    result = ((result ^ (result >> 13)) * 0xC2B2AE35) & _MASK
    result ^= result >> 16
    return result - (1 << 32) if result >= 1 << 31 else result


def shodan_hash(icon: bytes) -> int:
    """Shodan's ``http.favicon.hash``: line-wrapped base64, then MurmurHash3."""
    return murmur3_32(base64.encodebytes(icon))


def _item(state: str, value: str, **extra) -> dict:
    return {"label": "Favicon — αποτύπωμα", "value": value,
            "provider": PROVIDER, "provider_status": state, **extra}


async def favicon_item(domain: str) -> dict:
    """Fetch ``/favicon.ico`` from the target itself and fingerprint it."""
    from . import capture
    try:
        async with httpx.AsyncClient(
                timeout=httpx.Timeout(10.0, connect=5.0),
                headers={"User-Agent": f"OSINT-Investigator/{VERSION}"},
                **http_client_kwargs()) as client:
            response = await capture.safe_get(
                client, f"https://{domain}/favicon.ico", max_bytes=MAX_BYTES,
                proxy_resolves=bool(proxy_from_env()))
    except Exception as exc:
        return _item(provider_status.classify_exception(exc),
                     "Άγνωστο — η πηγή δεν απάντησε", status="unknown")
    # Many sites answer a missing file with their home page and HTTP 200.
    kind = response.headers.get("content-type", "").lower()
    if response.status_code in (404, 410) or "text/html" in kind \
            or (response.status_code == 200 and not response.content):
        return _item("no-result", "Δεν βρέθηκε favicon στο /favicon.ico",
                     status="not-found")
    if response.status_code != 200:
        return _item(provider_status.classify_http_status(
            response.status_code), "Άγνωστο — η πηγή δεν απάντησε",
            status="unknown", http_status=response.status_code)
    number = shodan_hash(response.content)
    digest = hashlib.sha256(response.content).hexdigest()
    return _item(
        "success", f"Shodan hash {number} · SHA-256 {digest}",
        url=f"https://www.shodan.io/search?query=http.favicon.hash%3A{number}")
