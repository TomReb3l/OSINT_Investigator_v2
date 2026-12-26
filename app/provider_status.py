"""Central provider-status classification (QA-008).

One vocabulary for every external provider, used by badges, counters,
clipboard summaries and exports:

success / no-result / timeout / unavailable / authentication-error /
quota-exceeded / skipped / failed

Classification is evidence-based: HTTP 401 is an authentication error,
HTTP 429 / 402 and explicit credit/quota evidence are quota-exceeded,
and HTTP 403 is *not* blindly an authentication error — it only becomes
one when the provider body says the key/credentials were rejected, or
quota-exceeded when the body says quota/credits/rate.  Otherwise a 403
stays an honest ``failed`` (forbidden for an unknown reason).
"""
from __future__ import annotations

import re

import httpx

PROVIDER_STATUSES = ("success", "no-result", "timeout", "unavailable",
                     "authentication-error", "quota-exceeded",
                     "skipped", "failed")

_QUOTA_RE = re.compile(
    r"quota|credit|rate.?limit|too many requests|limit exceeded|"
    r"usage limit|exhausted|insufficient.*(fund|balance|credit)", re.I)
_AUTH_RE = re.compile(
    r"invalid.*(api.?key|key|token|credential)|unauthori[sz]ed|"
    r"authentication|api.?key.*(invalid|rejected|missing|required)|"
    r"bad.*(api.?key|credential)", re.I)


def classify_http_status(code: int | None, body: str = "") -> str:
    """Provider status from an HTTP response code + body evidence."""
    body = body or ""
    if code == 401:
        return "authentication-error"
    if code in (402, 429):
        return "quota-exceeded"
    if code == 403:
        if _QUOTA_RE.search(body):
            return "quota-exceeded"
        if _AUTH_RE.search(body):
            return "authentication-error"
        return "failed"
    if code == 404:
        return "no-result"
    if code == 408:
        return "timeout"
    if code == 422 and _QUOTA_RE.search(body):
        return "quota-exceeded"
    if code is not None and code >= 500:
        return "unavailable"
    return "failed"


def classify_exception(exc: Exception) -> str:
    """Provider status from a raised exception (no response received)."""
    if isinstance(exc, (TimeoutError, httpx.TimeoutException)):
        return "timeout"
    if isinstance(exc, httpx.HTTPStatusError):
        resp = exc.response
        code = resp.status_code if resp is not None else None
        body = ""
        try:
            body = resp.text[:2000] if resp is not None else ""
        except Exception:
            body = ""
        return classify_http_status(code, body)
    if isinstance(exc, (httpx.ConnectError, httpx.NetworkError)):
        return "unavailable"
    return "failed"


def classify_item_text(text: str) -> str | None:
    """Legacy/stored item text -> status, when it carries HTTP evidence.

    Stored investigations produced before QA-008 have no structured
    provider_status; their item values still say e.g. "(HTTP 401)".
    Returns None when there is no usable evidence.
    """
    m = re.search(r"HTTP\s*(\d{3})", text or "")
    if not m:
        return None
    return classify_http_status(int(m.group(1)), text)
