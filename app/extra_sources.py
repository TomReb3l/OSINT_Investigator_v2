"""Live, key-less research sources: GLEIF, Bluesky, GitHub, TED, Telegram and
Common Crawl.

Every source reports an authoritative provider status, a failure is "unknown"
(never "not found") and our own request rate is capped per provider. Sanctions
lists, which are searched locally, live in :mod:`app.sanctions`.
"""
from __future__ import annotations

import html
import json
import re
from urllib.parse import quote, urlsplit

import httpx

from . import modules
from .source_items import name_key, source_item, throttle, unanswered

# -------------------------------------------------------------------- GLEIF
GLEIF_URL = "https://api.gleif.org/api/v1/lei-records"


def parse_gleif(data: dict, limit: int = 5) -> list[dict]:
    """LEI records -> items. Name and LEI sit in their own item so that
    protected exports can mask them."""
    items: list[dict] = []
    for record in ((data or {}).get("data") or [])[:limit]:
        attributes = record.get("attributes") or {}
        entity = attributes.get("entity") or {}
        name = (entity.get("legalName") or {}).get("name")
        lei = attributes.get("lei") or record.get("id")
        if not name or not lei:
            continue
        registered = entity.get("registeredAs")
        address = entity.get("legalAddress") or {}
        identity = " · ".join(
            str(x) for x in (name, f"LEI {lei}",
                             f"№ {registered}" if registered else "") if x)
        details = " · ".join(
            str(x) for x in (address.get("country"), entity.get("status")) if x)
        items.append(source_item(
            "GLEIF", "gleif", "success", "GLEIF — νομική επωνυμία & LEI",
            identity, status="possible",
            url=f"https://search.gleif.org/#/record/{quote(str(lei))}"))
        if details:
            items.append(source_item(
                "GLEIF", "gleif", "success",
                "GLEIF — χώρα & κατάσταση εγγραφής", details))
    return items


async def gleif_items(client: httpx.AsyncClient, name: str,
                      caveats: list) -> list[dict]:
    """Legal entities whose LEI record carries this legal name."""
    if not modules.allowed("gleif"):
        return []
    label = "GLEIF — μητρώο LEI"
    try:
        await throttle("GLEIF")
        response = await client.get(
            GLEIF_URL, params={"filter[entity.legalName]": name,
                               "page[size]": "5"},
            headers={"Accept": "application/vnd.api+json"})
        if response.status_code != 200:
            return [unanswered("GLEIF", "gleif", label, caveats,
                                response=response)]
        items = parse_gleif(response.json())
    except Exception as exc:
        return [unanswered("GLEIF", "gleif", label, caveats, exc=exc)]
    if not items:
        return [source_item("GLEIF", "gleif", "no-result", label,
                      "Καμία εγγραφή LEI με αυτή την επωνυμία (πολλές "
                      "εταιρείες δεν έχουν LEI)", status="not-found")]
    return items


# ------------------------------------------------------------------ Bluesky
BLUESKY_URL = "https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile"
_HANDLE_RE = re.compile(
    r"^(?=.{4,253}$)([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
    r"[a-zA-Z][a-zA-Z0-9-]*$")


def bluesky_handle(username: str) -> str | None:
    """A username with a dot is a full (domain) handle; otherwise the default
    ``.bsky.social`` one. Characters Bluesky does not allow give None."""
    handle = username if "." in username else f"{username}.bsky.social"
    return handle.lower() if _HANDLE_RE.match(handle) else None


async def bluesky_lookup(client: httpx.AsyncClient, username: str,
                         caveats: list) -> tuple[list[dict], str]:
    """(items, profile description) for the handle derived from username."""
    handle = bluesky_handle(username)
    if handle is None:
        return [], ""
    label = "Bluesky — δημόσια στοιχεία"
    try:
        await throttle("Bluesky API")
        response = await client.get(BLUESKY_URL, params={"actor": handle})
        if response.status_code == 400 and \
                "profile not found" in (response.text or "").lower():
            return [source_item("Bluesky API", "profile_apis", "no-result", label,
                          "Δεν βρέθηκε", status="not-found")], ""
        if response.status_code != 200:
            return [unanswered("Bluesky API", "profile_apis", label, caveats,
                                response=response)], ""
        data = response.json()
        description = " ".join(str(data.get("description") or "").split())
        followers = data.get("followersCount")
        created = str(data.get("createdAt") or "")[:10]
        bits = [data.get("displayName"), description[:160],
                f"ακόλουθοι {followers}" if followers is not None else "",
                f"από {created}" if created else ""]
        return [source_item("Bluesky API", "profile_apis", "success", label,
                      " · ".join(str(b) for b in bits if b) or "—",
                      status="found",
                      url=f"https://bsky.app/profile/{quote(handle)}")], \
            description
    except Exception as exc:
        return [unanswered("Bluesky API", "profile_apis", label, caveats,
                            exc=exc)], ""


# ------------------------------------------------------------------- GitHub
def parse_github_repos(data, limit: int = 5) -> str:
    """One line per repository: name, language, last push, fork flag."""
    names = []
    for repo in (data or [])[:limit]:
        name = str(repo.get("name") or "")[:100]
        if not name:
            continue
        extra = [str(x) for x in (repo.get("language"),
                                  str(repo.get("pushed_at") or "")[:10]) if x]
        if repo.get("fork"):
            extra.append("fork")
        names.append(f"{name} ({', '.join(extra)})" if extra else name)
    return " · ".join(names)


async def github_repo_items(client: httpx.AsyncClient, username: str,
                            caveats: list) -> list[dict]:
    """Most recently pushed public repositories of a confirmed GitHub user."""
    label = "GitHub — πρόσφατα δημόσια repositories"
    try:
        await throttle("GitHub API")
        response = await client.get(
            f"https://api.github.com/users/{quote(username)}/repos",
            params={"sort": "pushed", "per_page": "5"},
            headers={"Accept": "application/vnd.github+json"})
        if response.status_code != 200:
            return [unanswered("GitHub API", "profile_apis", label, caveats,
                                response=response)]
        summary = parse_github_repos(response.json())
    except Exception as exc:
        return [unanswered("GitHub API", "profile_apis", label, caveats,
                            exc=exc)]
    if not summary:
        return [source_item("GitHub API", "profile_apis", "no-result", label,
                      "Δεν βρέθηκαν δημόσια repositories",
                      status="not-found")]
    return [source_item("GitHub API", "profile_apis", "success", label, summary,
                  url=f"https://github.com/{quote(username)}?tab=repositories")]


# ---------------------------------------------------------------------- TED
TED_URL = "https://api.ted.europa.eu/v3/notices/search"


def _ted_text(value) -> str:
    """TED fields are ``{language: text | [text]}``; English first."""
    if isinstance(value, dict):
        value = value.get("eng") or next(iter(value.values()), "")
    if isinstance(value, list):
        value = value[0] if value else ""
    return " ".join(str(value or "").split())


def _ted_winners(notice: dict) -> list:
    """Every winner name of a notice, whatever its language."""
    field = notice.get("winner-name") or {}
    groups = field.values() if isinstance(field, dict) else [field]
    return [winner for group in groups
            for winner in (group if isinstance(group, list) else [group])]


def parse_ted(data: dict, name: str) -> list[dict]:
    """Notices -> items, saying whether the winner name is the same or similar."""
    items = []
    for notice in (data or {}).get("notices") or []:
        number = str(notice.get("publication-number") or "")
        exact = any(name_key(winner) == name_key(name)
                    for winner in _ted_winners(notice))
        value = " · ".join(x for x in (
            str(notice.get("publication-date") or "")[:10],
            _ted_text(notice.get("buyer-name")),
            _ted_text(notice.get("notice-title"))[:160]) if x)
        items.append(source_item(
            "TED", "ted", "success",
            "TED — σύμβαση με ίδια επωνυμία αναδόχου" if exact
            else "TED — σύμβαση με παρόμοια επωνυμία αναδόχου",
            value, status="possible",
            url=f"https://ted.europa.eu/en/notice/-/detail/{quote(number)}"))
    return items


async def ted_items(client: httpx.AsyncClient, name: str,
                    caveats: list) -> list[dict]:
    """EU public procurement notices naming the company as winner."""
    if not modules.allowed("ted"):
        return []
    label = "TED — ευρωπαϊκές δημόσιες συμβάσεις"
    term = " ".join(re.sub(r'["\\]', " ", name).split())
    try:
        await throttle("TED")
        response = await client.post(TED_URL, json={
            "query": f'winner-name ~ "{term}" SORT BY publication-date DESC',
            "fields": ["publication-number", "publication-date", "buyer-name",
                       "notice-title", "winner-name"],
            "limit": 5})
        if response.status_code != 200:
            return [unanswered("TED", "ted", label, caveats,
                                response=response)]
        data = response.json()
        items = parse_ted(data, name)
    except Exception as exc:
        return [unanswered("TED", "ted", label, caveats, exc=exc)]
    if not items:
        return [source_item("TED", "ted", "no-result", label,
                      "Δεν βρέθηκαν ανακοινώσεις με αυτή την επωνυμία ως "
                      "ανάδοχο", status="not-found")]
    total = data.get("totalNoticeCount")
    return [source_item("TED", "ted", "success", label,
                  f"Ανακοινώσεις συνολικά: {total} (εμφανίζονται έως "
                  f"{len(items)})")] + items


# ----------------------------------------------------------------- Telegram
_TELEGRAM_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{3,31}$")
_TELEGRAM_FIELD = (
    r'class="tgme_channel_info_{}"[^>]*>(.*?)</div>')


def _telegram_text(page: str, field: str) -> str:
    """Plain text of one channel header field of the preview page."""
    match = re.search(_TELEGRAM_FIELD.format(field), page, re.DOTALL)
    if not match:
        return ""
    text = re.sub(r"<br\s*/?>", " ", match.group(1))
    return " ".join(html.unescape(re.sub(r"<[^>]+>", "", text)).split())


async def telegram_lookup(client: httpx.AsyncClient, username: str,
                          caveats: list) -> tuple[list[dict], str]:
    """(items, description) from the public web preview of a channel. A user
    account or a private channel has no preview, so that is never read as
    «no such account»."""
    if not _TELEGRAM_RE.match(username):
        return [], ""
    label = "Telegram — δημόσιο κανάλι"
    try:
        await throttle("Telegram")
        response = await client.get(f"https://t.me/s/{quote(username)}",
                                    follow_redirects=False)
        page = response.text or ""
        title = _telegram_text(page, "header_title") \
            if response.status_code == 200 else ""
        if response.status_code in (301, 302):
            return [source_item(
                "Telegram", "profile_apis", "no-result", label,
                "Χωρίς δημόσια προεπισκόπηση καναλιού (μπορεί να υπάρχει "
                "λογαριασμός ή ιδιωτικό κανάλι — έλεγξε χειροκίνητα)",
                status="not-found")], ""
        if not title:
            if response.status_code != 200:
                return [unanswered("Telegram", "profile_apis", label,
                                    caveats, response=response)], ""
            return [source_item("Telegram", "profile_apis", "failed", label,
                          "Άγνωστο — μη αναγνωρίσιμη απάντηση της πηγής",
                          status="unknown")], ""
        description = _telegram_text(page, "description")
        counter = re.search(
            r'counter_value">([^<]+)</span>\s*<span class="counter_type">'
            r"subscribers?<", page)
        bits = [title, description[:160],
                f"συνδρομητές {counter.group(1)}" if counter else ""]
        return [source_item("Telegram", "profile_apis", "success", label,
                      " · ".join(b for b in bits if b), status="found",
                      url=f"https://t.me/s/{quote(username)}")], description
    except Exception as exc:
        return [unanswered("Telegram", "profile_apis", label, caveats,
                            exc=exc)], ""


# ------------------------------------------------------------- Common Crawl
# A public web archive. Its index lists the pages of a domain that a crawl
# saw, including hosts that certificates and DNS do not show.
CC_COLLECTIONS_URL = "https://index.commoncrawl.org/collinfo.json"
CC_LIMIT = 200


def parse_commoncrawl(text: str, domain: str) -> dict:
    """Index answer (one JSON object per line) -> captures, hosts, dates."""
    hosts: set[str] = set()
    dates: list[str] = []
    captures = 0
    for line in (text or "").splitlines():
        try:
            row = json.loads(line)
            host = urlsplit(row["url"]).hostname or ""
        except (ValueError, KeyError, TypeError):
            continue
        captures += 1
        if host == domain or host.endswith("." + domain):
            hosts.add(host)
        dates.append(str(row.get("timestamp") or "")[:8])
    dates = sorted(d for d in dates if d)
    return {"captures": captures, "hosts": sorted(hosts),
            "first": dates[0] if dates else "",
            "last": dates[-1] if dates else ""}


async def commoncrawl_items(client: httpx.AsyncClient, domain: str,
                            caveats: list) -> tuple[list[dict], list[str]]:
    """(items, hosts seen) for a domain in the newest Common Crawl index."""
    if not modules.allowed("commoncrawl"):
        return [], []
    label = "Common Crawl — αρχείο ιστού"
    provider = "Common Crawl"

    def failed(**how):
        return [unanswered(provider, "commoncrawl", label, caveats, **how)], []

    try:
        await throttle(provider)
        response = await client.get(CC_COLLECTIONS_URL)
        if response.status_code != 200:
            return failed(response=response)
        newest = response.json()[0]
        await throttle(provider)
        response = await client.get(newest["cdx-api"], params={
            "url": domain, "matchType": "domain", "output": "json",
            "limit": str(CC_LIMIT)})
        # The index answers 404 «No Captures found» for an unseen domain.
        if response.status_code == 404 and \
                "no captures" in (response.text or "").lower():
            found = parse_commoncrawl("", domain)
        elif response.status_code != 200:
            return failed(response=response)
        else:
            found = parse_commoncrawl(response.text, domain)
    except Exception as exc:
        return failed(exc=exc)
    index = str(newest.get("id") or "")
    if not found["captures"]:
        return [source_item(
            provider, "commoncrawl", "no-result", label,
            f"Καμία καταγραφή στο ευρετήριο {index} (καλύπτει μόνο ένα "
            "διάστημα συλλογής)", status="not-found")], []
    more = "+" if found["captures"] >= CC_LIMIT else ""
    summary = (f"{found['captures']}{more} καταγραφές στο {index} · "
               f"{found['first']}–{found['last']}")
    link = f"{newest['cdx-api']}?url={quote(domain)}&matchType=domain&output=json"
    items = [source_item(provider, "commoncrawl", "success", label, summary,
                         url=link)]
    if found["hosts"]:
        items.append(source_item(
            provider, "commoncrawl", "success",
            "Common Crawl — hosts που εμφανίζονται",
            ", ".join(found["hosts"][:30])))
    return items, found["hosts"]
