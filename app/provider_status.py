"""Central provider-status classification (QA-008/QA-011).

One vocabulary for every source, used by badges, counters, clipboard
summaries and exports:

success / partial / no-result / timeout / unavailable /
authentication-error / quota-exceeded / skipped / failed / local / manual

``partial`` means at least one sub-check returned data and at least one
other sub-check failed or was skipped; it must never be flattened to
``success``.  ``local`` is an offline check performed by this app (not a
provider answer) and ``manual`` is a link-only check the investigator
still has to perform (not answered, not failed).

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

PROVIDER_STATUSES = ("success", "partial", "no-result", "timeout",
                     "unavailable", "authentication-error",
                     "quota-exceeded", "skipped", "failed",
                     "local", "manual")
# Module-state statuses used only in source_status badges; counters fold
# them into "skipped" while the badge keeps the precise reason.
MODULE_STATUSES = ("disabled", "skipped-profile", "requires-key")
ANSWERED_STATUSES = ("success", "partial", "no-result")
FAILED_STATUSES = ("timeout", "unavailable", "authentication-error",
                   "quota-exceeded", "failed")
# Legacy badge spellings from stored results -> canonical status.
STATUS_ALIASES = {"answered": "success", "link-only": "manual",
                  "link_only": "manual"}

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
    if isinstance(exc, httpx.HTTPStatusError) or getattr(exc, "response", None) is not None:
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


def normalize_status(status) -> str | None:
    """Canonical status for a stored/legacy value, or None if unknown."""
    value = STATUS_ALIASES.get(str(status or "").strip(),
                               str(status or "").strip())
    return value if value in PROVIDER_STATUSES + MODULE_STATUSES else None


def aggregate_status(statuses) -> str:
    """Aggregate sub-check statuses into one honest provider status.

    Data plus any failure/skip is ``partial``.  An empty answer plus a
    failure keeps the specific failure (no data was obtained, so calling
    it partial would overstate it); the detail field carries both.
    """
    vals = [v for v in (normalize_status(x) for x in (statuses or []))
            if v in PROVIDER_STATUSES]
    if not vals:
        return "failed"
    if "partial" in vals:
        return "partial"
    if "success" in vals:
        rest = [v for v in vals if v not in ("success", "no-result")]
        return "partial" if rest else "success"
    if all(v == "no-result" for v in vals):
        return "no-result"
    if all(v == "skipped" for v in vals):
        return "skipped"
    if all(v == "local" for v in vals):
        return "local"
    if all(v == "manual" for v in vals):
        return "manual"
    for status in ("authentication-error", "quota-exceeded", "timeout",
                   "unavailable", "failed", "no-result", "skipped",
                   "manual", "local"):
        if status in vals:
            return status
    return "failed"


def _entry_key(entry: dict) -> str:
    # Name, not module: several distinct providers share one module
    # (e.g. profile_apis) and must not collapse into a single badge.
    name = re.sub(r"\s+", " ", str(entry.get("name") or "")).strip()
    name = re.sub(r"\s+(API|\(.*\))$", "", name).strip().casefold()
    return f"name:{name}"


def merge_entries(entries) -> list[dict]:
    """Dedupe provider entries by normalised name, aggregating repeats.

    The first entry wins for display fields; a repeated provider folds
    into it via aggregate_status and its detail/http evidence is kept,
    so counters never double-count and no provider silently disappears.
    """
    out: list[dict] = []
    by_key: dict[str, dict] = {}
    for raw in entries or []:
        if not isinstance(raw, dict):
            continue
        status = normalize_status(raw.get("status"))
        name = str(raw.get("name") or "").strip()
        if status is None or not name:
            continue
        entry = dict(raw)
        entry["name"] = name
        entry["status"] = status
        key = _entry_key(entry)
        existing = by_key.get(key)
        if existing is None:
            by_key[key] = entry
            out.append(entry)
            continue
        merged = aggregate_status([existing["status"], status]) \
            if status in PROVIDER_STATUSES and \
            existing["status"] in PROVIDER_STATUSES else existing["status"]
        # A precise module-skip reason yields to a real provider outcome,
        # and a real outcome is never overwritten by a skip reason.
        if existing["status"] in MODULE_STATUSES and status in PROVIDER_STATUSES:
            merged = status
        existing["status"] = merged
        details = [str(x.get("detail")) for x in (existing, entry)
                   if x.get("detail")]
        if details:
            existing["detail"] = "; ".join(dict.fromkeys(details))
        if entry.get("http_status") and not existing.get("http_status"):
            existing["http_status"] = entry["http_status"]
        for field in ("module", "reason", "count", "check", "verified"):
            if entry.get(field) and not existing.get(field):
                existing[field] = entry[field]
    return out


def status_counts(entries) -> dict:
    """Authoritative counters over deduped source-status entries.

    ``answered`` counts success+partial+no-result (the source replied);
    local/manual/skipped are never counted as answered or failed.
    """
    merged = merge_entries(entries)
    counts = {status: 0 for status in PROVIDER_STATUSES}
    counts.update({"total": len(merged), "answered": 0, "failed_total": 0})
    for entry in merged:
        status = entry["status"]
        if status in MODULE_STATUSES:
            counts["skipped"] += 1
            continue
        counts[status] += 1
        if status in ANSWERED_STATUSES:
            counts["answered"] += 1
        if status in FAILED_STATUSES:
            counts["failed_total"] += 1
    return counts


def local_entry(name: str, detail: str = "", module: str = "",
                method: str = "") -> dict:
    """QA-012: explicit metadata for an offline/local check."""
    entry = {"name": name, "status": "local",
             "check": {"kind": "local", "network_request": False,
                       "provider_answered": False}}
    if detail:
        entry["detail"] = detail
    if module:
        entry["module"] = module
    if method:
        entry["check"]["method"] = method
    return entry


def manual_entry(name: str, count: int | None = None,
                 detail: str = "", module: str = "") -> dict:
    """Link-only/manual check: not answered, not failed, not skipped."""
    entry = {"name": name, "status": "manual",
             "check": {"kind": "manual", "network_request": False,
                       "provider_answered": False}}
    if count is not None:
        entry["count"] = int(count)
    if detail:
        entry["detail"] = detail
    if module:
        entry["module"] = module
    return entry
