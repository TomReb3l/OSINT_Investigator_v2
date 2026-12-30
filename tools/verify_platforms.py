#!/usr/bin/env python3
"""Verify the extended username platforms against the live sites.

Usage::

    python tools/verify_platforms.py path/to/sherlock/data.json
    python tools/verify_platforms.py --add-maigret path/to/maigret/data.json

The second form keeps the catalogue as it is and appends the sites of the
Maigret list (MIT) that pass the same verification.

Writes ``app/platforms.json`` (the runtime catalogue) and
``tests/fixtures/platforms.json`` (what each automatic site answered, with the
usernames replaced by synthetic ones, so that no real account is stored).

Each site is probed with a well-known account taken from the source list and
with two usernames that cannot exist. It becomes "auto" only if the first is
recognised as found and both others as not found by ``app.platforms.classify``
(the same function the application uses).
"""
from __future__ import annotations

import asyncio
import datetime
import json
import re
import secrets
import sys
from pathlib import Path
from urllib.parse import urlsplit

import httpx

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app import lookups, platforms  # noqa: E402

HEADERS = {"User-Agent": lookups.UA["User-Agent"]}
SYNTHETIC_PRESENT, SYNTHETIC_MISSING = "demo_user", "nobody_here"


# Never listed, whatever they answer.
EXCLUDED = {
    # Data from infostealer logs: outside what the product may use.
    "HudsonRock",
    # A name starting with four digits reads as a licence plate next to a
    # table heading («URL 1337x») and blocks protected PDF exports.
    "1000Kitap", "1337x",
    # Dating, webcam and anonymous-message services: an account there is
    # sensitive personal data that a username sweep should not collect.
    "Chatujme.cz", "datingRU", "interpals", "Kik", "RoyalCams", "Tellonym.me",
    # A faith community, and a payment page that can show the holder's name.
    "theyeshivaworld.com", "Revolut.me",
}


# Maigret tags of services where an account would reveal something sensitive
# (health, faith, politics, sex life, gambling) or that are not fit to query.
SENSITIVE_TAGS = {"porn", "erotic", "dating", "webcam", "adult", "medicine",
                  "psychology", "religion", "esoteric", "politics", "gambling",
                  "hacking"}
# The same, for sites whose tags do not say it.
SENSITIVE_WORDS = re.compile(
    "porn|sex|xxx|adult|erotic|dating|escort|fetish|swing|nude|naked|cams?\\b|"
    "gay|lesbi|drug|cannabis|weed|patient|health|church|pray|leak|breach",
    re.IGNORECASE)
# How many Maigret sites are probed, and how many of those that pass are
# added, best ranked first. The whole check has to fit its time budget.
MAIGRET_LIMIT = 500
MAIGRET_ADD = 100


def _domain(url: str) -> str:
    host = urlsplit(url.replace("{u}", "x").replace("{}", "x")).hostname or ""
    return ".".join(host.split(".")[-2:])


def _already_covered() -> set:
    """Sites that the built-in lists check or link already."""
    urls = [tpl for _n, tpl, _r in lookups.PLATFORMS]
    urls += [tpl for _n, tpl in lookups.MANUAL_PROFILE_LINKS]
    return {_domain(u) for u in urls}


# Checked by hand: the public profile page of these shows no account to a
# visitor who is not signed in.
PAGE_HIDES_PROFILE = {"Duolingo", "Freelancer", "Topcoder"}


def candidates(source: dict) -> list[tuple[dict, str]]:
    """``(site entry, known username)`` from a Sherlock-format list."""
    covered, out = _already_covered(), []
    for name, data in sorted(source.items(), key=lambda kv: kv[0].lower()):
        if name in EXCLUDED or not isinstance(data, dict) or "url" not in data \
                or data.get("isNSFW") or _domain(data["url"]) in covered:
            continue
        site = {"name": name, "url": data["url"].replace("{}", "{u}")}
        if data.get("urlProbe"):
            site["probe"] = data["urlProbe"].replace("{}", "{u}")
        if data.get("regexCheck"):
            site["pattern"] = data["regexCheck"]
        if data.get("headers"):
            site["headers"] = data["headers"]
        message = data.get("errorMsg")
        if message:
            site["missing_text"] = [message] if isinstance(message, str) \
                else list(message)
        if name in PAGE_HIDES_PROFILE and "probe" in site:
            site["page_hides_profile"] = True
        # Sites that need a POST request stay manual.
        site["method"] = data.get("request_method", "GET")
        out.append((site, data.get("username_claimed", "")))
    return out


def from_maigret(data: dict, listed: list[dict]) -> dict:
    """New Maigret sites in the Sherlock format that :func:`candidates` reads.

    Sites that need a shared engine, a POST request or another check than the
    status code or a "missing" text are left out, as are sites whose domain the
    catalogue already has.
    """
    taken = {_domain(site["url"]) for site in listed} | _already_covered()
    names = {site["name"].lower() for site in listed}
    ranked = sorted(data["sites"].items(), key=lambda item: (
        item[1].get("alexaRank") or 10 ** 9, item[0].lower()))
    out: dict = {}
    for name, site in ranked:
        url = site.get("url", "")
        if site.get("disabled") or site.get("engine") or site.get("type") \
                or site.get("requestMethod") or site.get("requestPayload") \
                or site.get("activation") or site.get("protection") \
                or site.get("checkType") not in ("status_code", "message") \
                or url.count("{username}") != 1 \
                or not url.startswith("https://") \
                or not site.get("usernameClaimed") \
                or SENSITIVE_TAGS & set(site.get("tags", ())) \
                or SENSITIVE_WORDS.search(f"{name} {url}") \
                or re.search(r"^\d|\d{4}", name) or name.lower() in names \
                or _domain(url.replace("{username}", "x")) in taken:
            continue
        entry = {"url": url.replace("{username}", "{}"),
                 "username_claimed": site["usernameClaimed"]}
        if site.get("urlProbe"):
            entry["urlProbe"] = site["urlProbe"].replace("{username}", "{}")
            if "{}" not in entry["urlProbe"]:
                continue
        for theirs, ours in (("regexCheck", "regexCheck"),
                             ("headers", "headers"),
                             ("absenceStrs", "errorMsg")):
            if site.get(theirs):
                entry[ours] = site[theirs]
        out[name] = entry
        taken.add(_domain(url.replace("{username}", "x")))
        if len(out) >= MAIGRET_LIMIT:
            break
    return out


async def verify(client, site: dict, known: str, gate) -> tuple | None:
    """``(entry, fixture or None)``, or None when the site does not answer."""
    usable = site.pop("method") == "GET" and known \
        and platforms.accepts(site, known)
    missing = [platforms.control_username(), "zx" + secrets.token_hex(5)]
    async with gate:
        try:
            if not usable:
                await platforms.fetch(client, site, missing[0])
                return {**site, "tier": "manual"}, None
            answers = [await platforms.fetch(client, site, name)
                       for name in (known, *missing)]
        except Exception:
            return None  # unreachable or dead: not listed at all
    status, location, _body = answers[1]
    if 300 <= status < 400 and location:
        site["missing_redirect"] = urlsplit(location).path
    outcomes = [platforms.classify(site, name, *answer)
                for name, answer in zip((known, *missing), answers)]
    if outcomes != ["found", "not-found", "not-found"] \
            or not all(platforms.accepts(site, name) for name in missing):
        site.pop("missing_redirect", None)
        return {**site, "tier": "manual"}, None
    fixture = {
        "present": _sanitised(site, answers[0], known, SYNTHETIC_PRESENT),
        "missing": _sanitised(site, answers[1], missing[0],
                              SYNTHETIC_MISSING),
    }
    return {**site, "tier": "auto"}, fixture


def _sanitised(site: dict, answer: tuple, name: str, synthetic: str) -> dict:
    """Keep only what the classification looks at, without real data."""
    status, location, body = answer
    parts = [text for text in site.get("missing_text", ()) if text in body]
    if name.lower() in body.lower():
        parts.append(f"<title>{synthetic}</title>")
    return {"status": status, "location": urlsplit(location).path,
            "body": " ".join(parts)}


async def _verify_all(client, source: dict, gate) -> list:
    return await asyncio.gather(*[
        verify(client, site, known, gate)
        for site, known in candidates(source)])


async def run(source: dict) -> tuple[list[dict], dict]:
    """Verify every candidate twice. Returns ``(entries, fixtures)``."""
    gate = asyncio.Semaphore(platforms.CONCURRENCY)
    async with httpx.AsyncClient(timeout=httpx.Timeout(12.0, connect=6.0),
                                 headers=HEADERS) as client:
        results = await _verify_all(client, source, gate)
        # A second pass: a site that answers differently minutes later is not
        # dependable enough to be checked automatically.
        second = await _verify_all(client, source, gate)
    steady = {entry["name"] for entry, fixture in filter(None, second)
              if fixture}
    results = [(result[0] | {"tier": "manual"}, None)
               if result and result[1] and result[0]["name"] not in steady
               else result for result in results]
    today = datetime.date.today().isoformat()
    sites, fixtures = [], {}
    for entry, fixture in filter(None, results):
        if fixture:
            entry["verified"] = today
            fixtures[entry["name"]] = fixture
        else:
            entry = {key: entry[key] for key in
                     ("name", "url", "pattern", "tier") if key in entry}
        sites.append(entry)
    return sites, fixtures


FIXTURES = ROOT / "tests" / "fixtures" / "platforms.json"


def write(catalogue: dict, fixtures: dict) -> None:
    for target, data in ((platforms.CATALOGUE, catalogue),
                         (FIXTURES, fixtures)):
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(data, ensure_ascii=False, indent=1) + "\n",
                          encoding="utf-8")
    auto = sum(site["tier"] == "auto" for site in catalogue["sites"])
    print(f"auto={auto} manual={len(catalogue['sites']) - auto}")


def _read(path) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


async def main(path: str) -> None:
    sites, fixtures = await run(_read(path))
    write({"source": "Sherlock Project (MIT)",
           "checked": datetime.date.today().isoformat(), "sites": sites},
          fixtures)


async def add_maigret(path: str) -> None:
    catalogue, fixtures = _read(platforms.CATALOGUE), _read(FIXTURES)
    source = from_maigret(_read(path), catalogue["sites"])
    sites, new_fixtures = await run(source)
    # Only automatic sites are worth adding; unverified links would be noise.
    rank = {name: position for position, name in enumerate(source)}
    added = sorted((s for s in sites if s["tier"] == "auto"),
                   key=lambda s: rank[s["name"]])[:MAIGRET_ADD]
    catalogue["sites"] += added
    new_fixtures = {s["name"]: new_fixtures[s["name"]] for s in added}
    catalogue["source"] = "Sherlock Project (MIT), Maigret (MIT)"
    write(catalogue, fixtures | new_fixtures)


if __name__ == "__main__":
    if sys.argv[1] == "--add-maigret":
        asyncio.run(add_maigret(sys.argv[2]))
    else:
        asyncio.run(main(sys.argv[1]))
