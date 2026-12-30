"""Entity extraction, normalization and pivot suggestion helpers.

Used for automatic pivoting (candidate entities found inside investigation
results and captured web pages) and for cross-case "seen before" matching.
Extraction is deliberately conservative: a denylist removes search engines,
lookup services and platform hosts that appear in our own result links, and
the original target is always excluded.
"""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse

import phonenumbers

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
URL_RE = re.compile(r"https?://[^\s<>\"'\)\]}]+", re.IGNORECASE)
IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
ETH_RE = re.compile(r"\b0x[0-9a-fA-F]{40}\b")
BTC_RE = re.compile(
    r"\b(?:bc1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{11,71}"
    r"|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b", re.IGNORECASE)
IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){3,7}(?: ?[A-Z0-9]{1,3})?\b")
# Bare domains only for well-known TLDs, to avoid matching filenames etc.
_TLDS = ("gr", "com", "net", "org", "eu", "io", "info", "biz", "gov", "edu",
         "co", "me", "tv", "cc", "online", "site", "xyz", "top", "club",
         "cy", "uk", "de", "fr", "it", "es", "nl", "ru", "cn", "us", "ca",
         "au", "ch", "at", "be", "se", "no", "dk", "fi", "pl", "cz", "ro",
         "bg", "al", "mk", "rs", "tr", "il", "ae", "sa", "eg", "in", "jp",
         "kr", "br", "mx", "ar", "cl", "za", "ng", "ke", "ma", "dz", "tn")
DOMAIN_RE = re.compile(
    r"(?<![\w@./-])((?:[a-zA-Z0-9-]+\.)+(?:" + "|".join(_TLDS) + r"))\b",
    re.IGNORECASE,
)

# Hosts that appear in our own lookup links / infrastructure — never pivots.
DENY_DOMAINS = {
    "example.com", "example.org", "example.net", "schema.org", "w3.org",
    "google.com", "www.google.com", "bing.com", "www.bing.com",
    "duckduckgo.com", "gravatar.com", "crt.sh", "rdap.org", "who.is",
    "securitytrails.com", "virustotal.com", "www.virustotal.com",
    "urlscan.io", "web.archive.org", "archive.org", "shodan.io",
    "www.shodan.io", "abuseipdb.com", "www.abuseipdb.com", "bgp.tools",
    "stat.ripe.net", "ripe.net", "ipwho.is", "openstreetmap.org",
    "www.openstreetmap.org", "publicity.businessportal.gr",
    "businessportal.gr", "diavgeia.gov.gr", "11888.gr", "www.11888.gr", "foritotita.gr",
    "www.foritotita.gr", "ec.europa.eu", "aade.gr", "www.aade.gr",
    "truecaller.com", "www.truecaller.com", "sync.me", "wa.me",
    "haveibeenpwned.com", "lens.google.com", "tineye.com", "yandex.com",
    "grweb.ics.forth.gr", "dns.google", "api.shodan.io", "opencar.data.gov.gr",
    "opencar.services.gov.gr", "opendata.rdw.nl", "ovi.rdw.nl", "vpic.nhtsa.dot.gov",
    "www.virustotal.com", "localhost",
    # Sprint 2 lookup services appearing in our own result links.
    "internetdb.shodan.io", "mempool.space", "blockstream.info",
    "blockchair.com", "etherscan.io", "eth.blockscout.com",
    "blockscout.com", "api.github.com", "iban.com", "www.iban.com",
    # Mail infrastructure that shows up in MX/SPF records — low pivot value.
    "protection.outlook.com", "mcsv.net", "mktomail.com", "sendgrid.net",
    "mail.zendesk.com", "zendesk.com", "mailgun.org", "amazonses.com",
    "googlehosted.com", "aspmx.l.google.com",
}
# Platform hosts: usernames are extracted from their profile URLs, but the
# host itself is not a useful domain pivot.
PLATFORM_HOSTS = {
    "github.com", "gitlab.com", "reddit.com", "www.reddit.com", "x.com",
    "twitter.com", "instagram.com", "www.instagram.com", "tiktok.com",
    "www.tiktok.com", "youtube.com", "www.youtube.com", "t.me",
    "twitch.tv", "www.twitch.tv", "pinterest.com", "www.pinterest.com",
    "medium.com", "dev.to", "news.ycombinator.com", "steamcommunity.com",
    "open.spotify.com", "soundcloud.com", "flickr.com", "www.flickr.com",
    "keybase.io", "mastodon.social", "bsky.app", "about.me",
    "patreon.com", "www.patreon.com", "hub.docker.com", "facebook.com",
    "www.facebook.com", "linkedin.com", "www.linkedin.com",
    "telegram.me", "discord.com", "discord.gg", "snapchat.com", "vk.com",
    "ok.ru", "linktr.ee", "beacons.ai", "onlyfans.com", "fansly.com",
    "chess.com", "www.chess.com", "roblox.com", "www.roblox.com",
    "strava.com", "www.strava.com", "untappd.com",
    "www.snapchat.com", "threads.net", "www.threads.net",
    "codeberg.org", "bitbucket.org", "www.npmjs.com", "pypi.org",
    "www.behance.net", "tumblr.com", "wordpress.com",
}

# Profile URL patterns -> username capture group.
PROFILE_PATTERNS = [
    (r"github\.com/([A-Za-z0-9-]{1,39})(?:[/?#]|$)",),
    (r"gitlab\.com/([A-Za-z0-9._-]{2,64})(?:[/?#]|$)",),
    (r"reddit\.com/(?:user|u)/([A-Za-z0-9_-]{3,20})(?:[/?#]|$)",),
    (r"(?:x|twitter)\.com/([A-Za-z0-9_]{1,15})(?:[/?#]|$)",),
    (r"instagram\.com/([A-Za-z0-9._]{1,30})(?:[/?#]|$)",),
    (r"tiktok\.com/@([A-Za-z0-9._]{2,24})(?:[/?#]|$)",),
    (r"youtube\.com/@([A-Za-z0-9._-]{3,30})(?:[/?#]|$)",),
    (r"t\.me/([A-Za-z][A-Za-z0-9_]{4,31})(?:[/?#]|$)",),
    (r"twitch\.tv/([A-Za-z0-9_]{4,25})(?:[/?#]|$)",),
    (r"medium\.com/@([A-Za-z0-9._-]{2,64})(?:[/?#]|$)",),
    (r"dev\.to/([A-Za-z0-9_]{2,64})(?:[/?#]|$)",),
    (r"keybase\.io/([A-Za-z0-9_]{2,64})(?:[/?#]|$)",),
    (r"facebook\.com/([A-Za-z0-9.]{5,64})(?:[/?#]|$)",),
    (r"linkedin\.com/in/([A-Za-z0-9-]{3,100})(?:[/?#]|$)",),
    (r"threads\.net/@([A-Za-z0-9._]{1,30})(?:[/?#]|$)",),
    (r"bsky\.app/profile/([A-Za-z0-9.-]{3,64})(?:[/?#]|$)",),
    (r"codeberg\.org/([A-Za-z0-9._-]{2,64})(?:[/?#]|$)",),
    (r"([A-Za-z0-9-]{2,64})\.tumblr\.com(?:[/?#]|$)",),
    (r"([A-Za-z0-9-]{2,64})\.wordpress\.com(?:[/?#]|$)",),
    (r"vk\.com/([A-Za-z0-9._]{2,64})(?:[/?#]|$)",),
    (r"linktr\.ee/([A-Za-z0-9._]{2,64})(?:[/?#]|$)",),
    (r"beacons\.ai/([A-Za-z0-9._]{2,64})(?:[/?#]|$)",),
    (r"chess\.com/member/([A-Za-z0-9_-]{2,64})(?:[/?#]|$)",),
    (r"untappd\.com/user/([A-Za-z0-9_-]{2,64})(?:[/?#]|$)",),
]
_PROFILE_RES = [re.compile(p[0], re.IGNORECASE) for p in PROFILE_PATTERNS]
_RESERVED_USERNAMES = {
    "login", "signup", "sign-up", "register", "home", "explore", "search",
    "settings", "profile", "user", "users", "admin", "support", "help",
    "about", "privacy", "terms", "watch", "channel", "c", "share",
    "intent", "hashtag", "reels", "stories", "p", "tv", "in", "company",
    "groups", "events", "marketplace", "gaming", "notifications",
    "messages", "bookmarks", "lists", "topics", "moments", "i", "s",
}


def normalize_target(type_: str, value: str) -> str:
    """Canonical form used for seen-before matching and pivot dedupe."""
    v = (value or "").strip()
    if type_ == "email":
        return v.lower()
    if type_ == "username":
        return v.lstrip("@").lower()
    if type_ == "domain":
        v = v.lower().rstrip(".")
        return v[4:] if v.startswith("www.") else v
    if type_ == "ip":
        try:
            return str(ipaddress.ip_address(v))
        except ValueError:
            return v.lower()
    if type_ == "phone":
        digits = re.sub(r"\D", "", v)
        raw = v if v.startswith("+") else (
            "+30" + digits if len(digits) == 10 and digits[:1] in "62"
            else "+" + digits if digits else v)
        try:
            number = phonenumbers.parse(raw, None)
            return phonenumbers.format_number(number, phonenumbers.PhoneNumberFormat.E164)
        except Exception:
            return "+" + digits if digits else v
    if type_ == "url":
        try:
            p = urlparse(v)
            host = (p.hostname or "").lower()
            if ":" in host:
                host = f"[{host}]"
            port = f":{p.port}" if p.port and p.port not in (80, 443) else ""
            path = p.path.rstrip("/") or "/"
            return f"{p.scheme.lower()}://{host}{port}{path}" + (f"?{p.query}" if p.query else "")
        except Exception:
            return v.lower()
    if type_ == "wallet":
        # ETH and bech32 BTC are case-insensitive; legacy BTC is not.
        if v.lower().startswith(("0x", "bc1")):
            return v.lower()
        return v
    if type_ == "iban":
        return re.sub(r"[\s\-]", "", v).upper()
    if type_ == "taxid":
        try:
            from .registry import parse_taxid
            parsed = parse_taxid(v)
            if parsed:
                return parsed["canonical"]
        except Exception:
            pass
        return re.sub(r"[\s.\-]", "", v).upper()
    if type_ in ("company", "person"):
        return " ".join(v.casefold().split())
    if type_ == "hash":
        return re.sub(r"\s", "", v).lower()
    if type_ == "plate":
        try:
            from .plate import normalize_plate
            return normalize_plate(v)["canonical"]
        except Exception:
            return re.sub(r"[\s\-.]", "", v).upper()
    if type_ == "vin":
        return re.sub(r"[\s\-]", "", v).upper()
    return v.lower()


# Well-known platforms and lookup services are not useful as pivots.
def _denied_domain(domain: str) -> bool:
    d = domain.lower().rstrip(".")
    if d in DENY_DOMAINS or d in PLATFORM_HOSTS:
        return True
    # Subdomains of denied hosts (e.g. api.github.com is fine to skip too,
    # but a real subdomain of an investigated domain should not be denied
    # unless the parent is a lookup service).
    parts = d.split(".")
    for i in range(1, len(parts) - 1):
        parent = ".".join(parts[i:])
        if parent in DENY_DOMAINS or parent in PLATFORM_HOSTS:
            return True
    return False


def _valid_domain(domain: str) -> bool:
    d = domain.lower().rstrip(".")
    if len(d) > 253 or "." not in d or _denied_domain(d):
        return False
    if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", d):
        return False
    return all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
               for label in d.split("."))


def extract_entities(text: str, exclude: set[tuple[str, str]] | None = None,
                     limit: int = 50) -> list[dict]:
    """Extract candidate pivot entities from free text / HTML / JSON.

    Returns [{type, value, normalized}] deduplicated, target excluded.
    Types: email, phone, domain, ip, url, username, wallet, iban.
    Wallet/IBAN candidates are checksum-validated before becoming pivots.
    """
    exclude = exclude or set()
    found: dict[tuple[str, str], dict] = {}
    if not text:
        return []
    text = text[:2_000_000]
    # SPF/DMARC records produce junk pivots (network ranges, rua mailboxes,
    # merged tokens like "40github.com") — strip them before extraction.
    text = re.sub(r"v=spf1[^\n]*", " ", text, flags=re.IGNORECASE)
    text = re.sub(r"v=DMARC1[^\n]*", " ", text, flags=re.IGNORECASE)
    text = re.sub(r"\bip[46]:[^\s;]+", " ", text, flags=re.IGNORECASE)

    def add(type_: str, value: str) -> None:
        value = value.strip().strip(".,;:!?()[]{}<>\"'")
        if not value or len(value) > 320:
            return
        normalized = normalize_target(type_, value)
        key = (type_, normalized)
        if key in exclude or key in found:
            return
        found[key] = {"type": type_, "value": value, "normalized": normalized}

    # URLs first (they also yield usernames/domains below).
    urls = []
    for match in URL_RE.findall(text):
        url = match.rstrip(".,;:!?")
        try:
            parsed = urlparse(url)
        except Exception:
            continue
        host = (parsed.hostname or "").lower()
        if not host:
            continue
        urls.append(url)
        # A URL on a lookup/search service is not a pivot; profile URLs are
        # handled as username pivots instead of URL pivots.
        is_profile = any(r.search(url) for r in _PROFILE_RES)
        if not _denied_domain(host) and host not in PLATFORM_HOSTS and not is_profile:
            add("url", url)
        if _valid_domain(host):
            add("domain", host)
        for pattern in _PROFILE_RES:
            m = pattern.search(url)
            if m:
                username = m.group(1).strip(".")
                if username.lower() not in _RESERVED_USERNAMES and not username.startswith("+"):
                    add("username", username)
                break

    for email in EMAIL_RE.findall(text):
        email = email.lower()
        domain = email.rsplit("@", 1)[1]
        if domain in ("example.com", "example.org", "example.net"):
            continue
        add("email", email)
        if _valid_domain(domain):
            add("domain", domain)

    for ip in IPV4_RE.findall(text):
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if addr.is_global:
            add("ip", str(addr))

    for domain in DOMAIN_RE.findall(text):
        d = domain.lower()
        # Skip merged-token artifacts like "40github.com" / "25.wikipedia.org"
        # (preference numbers glued to a domain in DNS record listings).
        first_label = d.split(".")[0]
        if re.fullmatch(r"\d+[a-z]{3,}", first_label):
            continue
        if _valid_domain(d):
            add("domain", d)

    # Wallets & IBANs: only checksum-valid candidates (mod-97 / base58 /
    # bech32), so random hex/digit strings do not become junk pivots.
    try:
        from .lookups import classify_wallet, is_valid_iban, normalize_iban
        for addr in ETH_RE.findall(text) + BTC_RE.findall(text):
            if classify_wallet(addr):
                add("wallet", addr)
        for candidate in IBAN_RE.findall(text):
            if is_valid_iban(candidate):
                add("iban", normalize_iban(candidate))
    except Exception:
        pass

    # Tax ids with explicit prefix (EL/GR ΑΦΜ, EU VAT) and file hashes.
    try:
        from .registry import parse_taxid, classify_hash
        for candidate in re.findall(
                r"\b(?:EL|GR)\d{9}\b|\b(?:DE|FR|IT|ES|NL|BE|AT|CY|BG|RO|PL)\d{8,12}\b",
                text.upper()):
            parsed = parse_taxid(candidate)
            if parsed:
                add("taxid", parsed["canonical"])
        for candidate in re.findall(r"\b[0-9a-fA-F]{64}\b|\b[0-9a-fA-F]{40}\b", text):
            if classify_hash(candidate):
                add("hash", candidate.lower())
    except Exception:
        pass

    # Greek plates + VINs (conservative patterns).
    try:
        from .plate import normalize_plate
        for candidate in re.findall(r"\b[A-Za-z\u0391-\u03c9]{3}[\s\-]?\d{4}\b", text):
            try:
                parsed = normalize_plate(candidate, "GR")
            except Exception:
                continue
            if parsed["plate"][:3].strip("ABEHIKMNOPTXYZ") == "":
                add("plate", parsed["canonical"])
        for candidate in re.findall(r"\b[A-HJ-NPR-Z0-9]{17}\b", text.upper()):
            if any(c.isalpha() for c in candidate):
                add("vin", candidate)
    except Exception:
        pass

    # .onion v3 addresses: checksum-validated, offline pivot only
    # (investigating one never connects to it — v2.18.0).
    try:
        from . import darkweb as _dw
        for candidate in re.findall(
                r"\b[a-z2-7]{56}\.onion\b", text.lower()):
            if _dw.validate_onion_v3(candidate)["valid"]:
                add("onion", candidate)
    except Exception:
        pass

    # Phone numbers: libphonenumber matcher with Greek default region also
    # catches +CC international formats. Keep only valid numbers to limit
    # false positives from dates/IDs.
    try:
        for match in phonenumbers.PhoneNumberMatcher(text, "GR"):
            number = match.number
            if not phonenumbers.is_valid_number(number):
                continue
            e164 = phonenumbers.format_number(
                number, phonenumbers.PhoneNumberFormat.E164)
            # Avoid treating long digit strings inside URLs/hashes as phones:
            # the matcher already requires plausible grouping for GR numbers.
            add("phone", e164)
            if len(found) >= limit * 2:
                break
    except Exception:
        pass

    # Prefer actionable types first when capping.
    order = {"email": 0, "phone": 1, "taxid": 2, "company": 3, "person": 3, "username": 4,
             "domain": 5, "ip": 6, "url": 7, "wallet": 8, "iban": 9, "hash": 10,
             "plate": 2, "vin": 3, "onion": 6}
    items = sorted(found.values(), key=lambda e: order.get(e["type"], 9))
    return items[:limit]


def investigation_text(result: dict) -> str:
    """Flatten an investigation result into extractable text."""
    parts = [result.get("summary", "")]
    for entity in result.get("entities", []) or []:
        if entity.get("pivot") is False:
            continue
        parts.append(f"{entity.get('type')}: {entity.get('value')}")
    for section in result.get("sections", []) or []:
        title = str(section.get("title", ""))
        # v2.31.0: manual/dork/dark-web/scan links and third-party pulse
        # or scan-history names are not documented pivots. Only reported
        # entities + finding item text feed extraction; raw URLs hidden.
        if section.get("kind") in ("darkweb", "provenance") or re.search(r"dork|προφίλ σάρωσης|scan profile|χειροκίνητ|manual|αναζητήσεις|search links|σύνδεσμοι επαλήθευσης|verification links|social|προφίλ|profile|δημόσια στοιχεία|otx|pulsedive|urlscan|φήμη|reputation|passive dns", title, re.I):
            continue
        for item in section.get("items", []) or []:
            label = str(item.get("label", ""))
            if re.search(r"otx|pulsedive|urlscan|pulse|ιστορικό|history|τελευταία σάρωση|latest scan", label + " " + title, re.I):
                continue
            parts.append(f"{label}: {item.get('value', '')}")
    return "\n".join(p for p in parts if p)
