"""Extended username check: a data-driven catalogue of further platforms.

``app/platforms.json`` lists each site with the signals that were observed to
separate an existing profile from a missing one. It is produced and refreshed
by ``tools/verify_platforms.py``; the site list is derived from the Sherlock and
Maigret projects (MIT licence, see ``THIRD_PARTY_NOTICES.md``).

A site is checked automatically ("auto") only if, at verification time, a
known account was recognised and two made-up usernames were not. All others
are offered as links to open by hand ("manual").

A hit is confirmed at run time with a control request for a made-up username:
a site that "finds" that one too (bot wall, changed page) answers nothing, so
the result is unknown.
"""
from __future__ import annotations

import asyncio
import json
import re
import secrets
from functools import lru_cache
from pathlib import Path
from urllib.parse import quote, urlsplit

import httpx

from . import modules

CATALOGUE = Path(__file__).with_name("platforms.json")
MAX_BODY_BYTES = 512 * 1024
CONCURRENCY = 20
# The whole extended check never takes longer than this; what has not
# answered by then is reported as unknown.
TIME_BUDGET_SECONDS = 30
# The public page of such a hit may show nothing without signing in.
_API_NOTE = "επιβεβαίωση από το API του site, η σελίδα ίσως δεν δείχνει προφίλ"
# Sites flagged "page_hides_profile": the link goes to the API answer instead.
_EVIDENCE_NOTE = ("απόδειξη: η απάντηση του API του site, η σελίδα προφίλ "
                  "δεν δείχνει τον λογαριασμό")
NAMES_PER_ROW = 50
_HOST_LABEL_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")


@lru_cache(maxsize=1)
def catalogue() -> tuple[dict, ...]:
    """Every platform entry of the catalogue."""
    return tuple(json.loads(CATALOGUE.read_text(encoding="utf-8"))["sites"])


def accepts(site: dict, username: str) -> bool:
    """Can this username exist on the site at all?"""
    if site.get("pattern") and not re.search(site["pattern"], username):
        return False
    # A username that becomes part of the host name must be a valid label.
    if "{u}" in (urlsplit(site["url"]).netloc or ""):
        return bool(_HOST_LABEL_RE.match(username))
    return True


def profile_url(site: dict, username: str) -> str:
    return site["url"].replace("{u}", quote(username))


def control_username() -> str:
    """A username that cannot belong to anyone."""
    return "q" + secrets.token_hex(6)


def classify(site: dict, username: str, status: int, location: str,
             body: str) -> str:
    """One response -> "found", "not-found" or "unknown".

    Anything that was not observed at verification time (rate limit, bot
    wall, another redirect, a page that does not name the user) is unknown.
    """
    missing_text = any(text in body for text in site.get("missing_text", ()))
    if missing_text and status in (200, 404, 410):
        return "not-found"
    if status in (404, 410):
        return "not-found"
    if 300 <= status < 400:
        expected = site.get("missing_redirect")
        gone = expected and urlsplit(location).path == expected
        return "not-found" if gone else "unknown"
    if status == 200 and username.lower() in body.lower():
        return "found"
    return "unknown"


async def fetch(client: httpx.AsyncClient, site: dict,
                username: str) -> tuple[int, str, str]:
    """``(status, redirect target, start of the body)``; no redirects."""
    url = site.get("probe", site["url"]).replace("{u}", quote(username))
    async with client.stream("GET", url, headers=site.get("headers"),
                             follow_redirects=False) as response:
        body = bytearray()
        async for chunk in response.aiter_bytes(65536):
            body.extend(chunk)
            if len(body) >= MAX_BODY_BYTES:
                break
        return (response.status_code, response.headers.get("location", ""),
                body.decode("utf-8", "replace"))


async def check_all(client: httpx.AsyncClient,
                    username: str) -> dict[str, list[dict]]:
    """Check every automatic site. Returns sites grouped by outcome."""
    sites = [s for s in catalogue()
             if s["tier"] == "auto" and accepts(s, username)]
    gate = asyncio.Semaphore(CONCURRENCY)

    async def ask(site: dict, name: str) -> str:
        return classify(site, name, *await fetch(client, site, name))

    async def one(site: dict) -> str:
        async with gate:
            try:
                outcome = await ask(site, username)
                if outcome == "found" and \
                        await ask(site, control_username()) == "found":
                    return "unknown"
                return outcome
            except Exception:
                return "unknown"

    tasks = [asyncio.create_task(one(site)) for site in sites]
    if tasks:
        _done, late = await asyncio.wait(tasks, timeout=TIME_BUDGET_SECONDS)
        for task in late:
            task.cancel()
        await asyncio.gather(*late, return_exceptions=True)
    outcome: dict[str, list[dict]] = {
        "found": [], "not-found": [], "unknown": []}
    for site, task in zip(sites, tasks):
        outcome["unknown" if task.cancelled() else task.result()].append(site)
    return outcome


def manual_links(username: str) -> list[dict]:
    return [{"label": s["name"], "url": profile_url(s, username)}
            for s in catalogue()
            if s["tier"] == "manual" and accepts(s, username)]


# ------------------------------------------------------- result for lookups
MODULE = "username_extended"
PROVIDER = "Εκτεταμένος έλεγχος πλατφορμών"


def _item(label: str, value: str, status: str, **extra) -> dict:
    state = {"found": "success", "not-found": "no-result",
             "unknown": "failed"}[status]
    return {"label": label, "value": value, "status": status,
            "provider": PROVIDER, "module": MODULE,
            "provider_status": state, **extra}


def _summary_items(label: str, status: str, sites: list[dict]) -> list[dict]:
    """The names of the sites with this outcome, a few rows at a time: one
    cell with hundreds of names would not fit on a page of the PDF report."""
    title = f"{label} ({len(sites)})"
    # "compact" keeps these long name lists out of the "what we found" box.
    return [{**_item(title, ", ".join(s["name"] for s in sites[i:i + NAMES_PER_ROW]),
                     status), "compact": True}
            for i in range(0, len(sites), NAMES_PER_ROW)]


def _found_item(site: dict, username: str) -> dict:
    if site.get("page_hides_profile"):
        url = site["probe"].replace("{u}", quote(username))
        value = f"{url} · {_EVIDENCE_NOTE}"
    else:
        url = profile_url(site, username)
        value = f"{url} · {_API_NOTE}" if "probe" in site else url
    return _item(site["name"], value, "found", url=url, verified=site["verified"])


async def extended_lookup(client: httpx.AsyncClient, username: str) -> dict:
    """What a username investigation shows for the extended catalogue.

    Each found profile is its own item. The sites without a hit are summed up
    in one line per outcome, so that hundreds of rows do not hide the finds.
    Returns ``{items, links, summary, status}``; all empty when the module is
    off.
    """
    if not modules.allowed(MODULE):
        return {"items": [], "links": [], "summary": "", "status": None}
    outcome = await check_all(client, username)
    items = [_found_item(s, username) for s in outcome["found"]]
    for status, label in (("unknown", "Άγνωστο"),
                          ("not-found", "Δεν βρέθηκε")):
        if outcome[status]:
            items += _summary_items(label, status, outcome[status])
    checked = sum(len(sites) for sites in outcome.values())
    hits = len(outcome["found"])
    answered = hits or outcome["not-found"]
    return {
        "items": items,
        "links": manual_links(username),
        "summary": f"εκτεταμένος έλεγχος βρήκε {hits} προφίλ σε σύνολο "
                   f"{checked} ακόμη σελίδων",
        "status": {
            "name": PROVIDER, "module": MODULE,
            "status": "success" if hits else
                      "no-result" if answered else "failed",
            "detail": f"{checked - len(outcome['unknown'])}/{checked} "
                      "απάντησαν"},
    }
