"""Centralized, field-aware export redaction (v2.31.23).

Protection modes
----------------
standard : full export as stored (secrets such as API keys/passwords are
           still never exported).
partial  : identifiers are partially masked (``j***@example.gr``,
           ``GR16 **** **** **** 0695``, ``192.168.*.*``), the investigator
           is masked (``d***``), coordinates are rounded to 2 decimals and
           screenshots/evidence files are excluded.
strict   : identifiers are removed (``[email removed]`` ...), the
           investigator is removed (``[removed]``), URLs keep only
           scheme+host (a Wayback Machine timestamp is preserved),
           coordinates are rounded to 1 decimal and screenshots/evidence
           files are excluded.

Legacy compatibility: the old boolean ``redacted=true`` maps to
``strict`` and ``redacted=false``/absent maps to ``standard``.  When an
explicit ``protection`` value is supplied it takes precedence over the
legacy boolean.  An unknown protection value is rejected
(:class:`InvalidProtectionError`).

Redaction is field-aware: the meaning of a field (investigator, target
type, entity ``type``/``value``, URL, filename, coordinates, hash,
timestamp, secret, metadata ...) decides how it is treated, on top of
pattern masking of free text (plain and encoded e-mail, formatted and
unformatted IBAN, phone, plate, IP, username/handle, VIN, wallet,
.onion, tax id, precise coordinates).  The name of a person under
investigation is hidden in any word order, spelling or derived username (see
:mod:`app.person_names`).  Investigator usernames/names and
username targets found in the structure are also scrubbed wherever they
reappear (free text, related entities, URLs, filenames, metadata).

After redaction the result is validated; if a full identifier survives
in partial/strict mode the export is blocked
(:class:`RedactionValidationError`) instead of leaking it.  Error
messages carry categories only, never the surviving value.  Stored data
is never modified: redaction works on copies.
"""
from __future__ import annotations

import copy
import re
from collections import Counter
from urllib.parse import quote, unquote, urlsplit, urlunsplit

import phonenumbers

from . import darkweb, entity_resolution, source_items
from .person_names import PersonNames
from .plate import COUNTRIES as _PLATE_COUNTRIES

PROTECTION_MODES = ("standard", "partial", "strict")

REMOVED = "[removed]"


class InvalidProtectionError(ValueError):
    """Unknown protection mode (endpoint: HTTP 400)."""


class RedactionValidationError(RuntimeError):
    """A full identifier survived redaction; export must be blocked.

    ``findings`` holds category names only, never values."""

    def __init__(self, findings, mode=None):
        self.findings = sorted(set(findings))
        # Protection mode that blocked the export (None when unknown), so
        # callers can give advice that is true for that mode.
        self.mode = mode
        super().__init__(
            "Redaction validation failed; export blocked "
            f"({', '.join(self.findings)}).")


def resolve_protection(protection=None, redacted=None) -> tuple[str, bool]:
    """Return ``(mode, legacy_redacted)``.

    Reject standard with redacted=true; legacy ``redacted=true`` -> ``strict``.
    """
    if protection is not None and str(protection).strip() != "":
        mode = str(protection).strip().lower()
        if redacted and mode == "standard":
            raise InvalidProtectionError("Conflicting export protection settings.")
        if mode not in PROTECTION_MODES:
            raise InvalidProtectionError(
                "Protection must be one of: standard, partial, strict.")
        return mode, bool(redacted)
    if redacted:
        return "strict", True
    return "standard", False


def is_redacted(mode: str) -> bool:
    return mode in ("partial", "strict")


# ------------------------------------------------------------------ fields
_INVESTIGATOR_KEYS = {
    "created_by", "author", "actor", "captured_by", "assignee",
    "investigator_name", "investigator_unit", "exported_by", "shared_by",
    "uploaded_by", "checked_by", "generated_by", "owner", "username",
    "investigator", "reviewer", "approved_by",
}
_PRESERVE_KEYS = {
    "id", "ids", "type", "kind", "status", "confidence", "lang", "version",
    "app_version", "protection", "priority", "http_status",
    "status_code", "count", "total", "passed", "degree", "betweenness",
    "degree_centrality", "bridge", "approximate", "manual", "pinned",
    "done", "changed", "is_demo", "demo", "redacted", "masked_fields",
    "screenshots_excluded", "validation", "investigation_id", "case_id",
    "entity_id", "ref_id", "investigation_ids", "relation", "action",
    "profile",
}
_URL_KEYS = {"url", "final_url", "href", "link", "source_url",
             "profile_url", "website", "permalink", "canonical_url"}
_FILENAME_KEYS = {"filename", "file_name", "original_filename",
                  "original_name", "attachment_name"}
_COORD_KEYS = {"lat": "lat", "latitude": "lat", "lon": "lon",
               "lng": "lon", "longitude": "lon"}
_NAME_KEYS = {"full_name", "person_name", "display_name", "real_name"}
_ADDRESS_KEYS = {"address", "postal_address", "home_address"}
_LOCATION_KEYS = {"place", "location", "city", "region", "country"}
_SERIAL_KEYS = {"serial", "serial_number", "device_id", "imei", "imsi"}

# entity/target type -> category
_TYPE_CATEGORY = {
    "email": "email", "phone": "phone", "telephone": "phone",
    "iban": "iban", "plate": "plate", "vehicle_plate": "plate",
    "vin": "vin", "ip": "ip", "ipv4": "ip", "ipv6": "ip",
    "username": "username", "handle": "username", "social": "username",
    "person": "name", "name": "name", "domain": "domain", "company": "company",
    "url": "url", "website": "url", "wallet": "wallet",
    "crypto": "wallet", "bitcoin": "wallet", "ethereum": "wallet",
    "onion": "onion", "taxid": "taxid", "tax_id": "taxid", "vat": "taxid",
    "afm": "taxid", "hash": "hash", "file": "filename", "image": "filename",
    "mac": "mac",
}
# item label (EL/EN) -> category, for label/value finding rows
_LABEL_CATEGORY = (
    (("email", "e-mail", "ηλεκτρονικό ταχυδρομείο"), "email"),
    (("iban",), "iban"),
    (("τηλέφωνο", "phone", "mobile", "κιν", "κινητ", "αριθμός κλήσης",
      "εθνική μορφή", "national format"), "phone"),
    (("πινακίδα", "plate"), "plate"),
    (("vin", "αριθμός πλαισίου"), "vin"),
    (("ip", "διεύθυνση ip"), "ip"),
    (("username", "όνομα χρήστη", "handle", "προφίλ"), "username"),
    (("αφμ", "vat", "tax"), "taxid"),
    (("wallet", "πορτοφόλι"), "wallet"),
    (("onion",), "onion"),
    (("ονοματεπώνυμο", "full name", "όνομα κατόχου", "όνομα στη λίστα",
      "listed name", "νομική επωνυμία", "legal name"), "name"),
    (("αρχείο", "filename", "file name"), "filename"),
    (("διεύθυνση κατοικίας", "address"), "address"),
)
# Short hints hide inside unrelated words («VoIP», «Gravatar», «κινδύνου»), so
# they count only as whole words (FIX-27). «ip-api» is a provider's name.
_WORD_HINTS = {
    hint: re.compile(r"(?<![^\W\d_])(?:" + body + r")(?![^\W\d_])")
    for hint, body in (
        ("ip", r"ip(?:s|v[46])?(?!-api)"), ("vin", r"vins?"),
        ("iban", r"ibans?"), ("vat", r"vat"), ("tax", r"tax(?:id)?"),
        ("αφμ", r"αφμ"), ("κιν", r"κιν"))
}
# Word beginnings: «κινητό», «κινητής», not «αυτοκινητο…».
_WORD_HINTS["κινητ"] = re.compile(r"(?<![^\W\d_])κινητ")
_SOCIAL_HOSTS = {
    "github.com", "gitlab.com", "x.com", "twitter.com", "instagram.com",
    "facebook.com", "tiktok.com", "linkedin.com", "youtube.com",
    "reddit.com", "t.me", "telegram.me", "linktr.ee", "vk.com",
    "pinterest.com", "twitch.tv", "threads.net", "bsky.app",
}
_SENSITIVE_QUERY_KEYS = {
    "email", "phone", "tel", "iban", "username", "user", "token",
    "api_key", "apikey", "password", "secret", "auth", "session",
    "plate", "vin", "afm", "vat", "taxid", "q", "query", "search",
    "target", "name",
}


def _key_parts(key: str) -> set:
    return set(re.split(r"[^a-z0-9]+", key.lower())) - {""}


# Fields with these names are blanked in protected modes.
def _is_secret_key(key: str) -> bool:
    parts = _key_parts(key)
    return bool(parts & {"password", "passwd", "secret", "token", "totp",
                         "authorization", "cookie", "credential",
                         "credentials", "apikey"}) \
        or key.lower() in ("api_key", "private_key", "session_id")


def _is_timestamp_key(key: str) -> bool:
    k = key.lower()
    return k in ("ts", "date", "time", "timestamp") \
        or k.endswith(("_at", "_date", "_time", "_timestamp"))


def _is_hash_key(key: str) -> bool:
    return bool(_key_parts(key) & {"sha256", "sha1", "md5", "hash"})


def _key_category(key: str) -> str | None:
    k = key.lower()
    parts = _key_parts(key)
    for hint, cat in (("email", "email"), ("iban", "iban"),
                      ("phone", "phone"), ("plate", "plate"),
                      ("vin", "vin"), ("username", "username"),
                      ("wallet", "wallet"), ("onion", "onion"),
                      ("tax", "taxid"), ("vat", "taxid"), ("afm", "taxid")):
        if hint in parts:
            return cat
    if k in ("ip", "ip_address", "ipv4", "ipv6"):
        return "ip"
    return None


def _label_category(label: str) -> str | None:
    text = str(label or "").strip().lower()
    if not text:
        return None
    for hints, cat in _LABEL_CATEGORY:
        if any(_WORD_HINTS[h].search(text) if h in _WORD_HINTS else h in text
               for h in hints):
            return cat
    return None


# ---------------------------------------------------------------- patterns
_WAYBACK_RE = re.compile(
    r"(web\.archive\.org/web/)(\d{4,14}(?:id_|if_|im_|js_|cs_)?)(/)",
    re.IGNORECASE)
_SHA_RE = re.compile(r"\b[0-9a-fA-F]{64}\b")
_UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
_DATE_RE = re.compile(
    r"\b\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2})?Z?)?\b")
# HTTP header / cookie date («Sun, 27 Dec 2026 17:57:24 GMT»): «Dec 2026» is
# not a plate. Weekday, time and zone are all required.
_HTTP_DATE_RE = re.compile(
    r"\b(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)(?:day|sday|nesday|rsday|urday)?, "
    r"\d{2}[ -](?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[ -]"
    r"\d{2}(?:\d{2})? \d{2}:\d{2}:\d{2} (?:GMT|UTC|[+-]\d{4})\b")
# An uploaded file's name can spell the target («example_org_<date>.webp»);
# strict removes such names like the filename fields. «screenshot.png» is the
# tool's own evidence file.
_MEDIA_NAME_RE = re.compile(
    r"(?<![\w\-.%])(?!screenshot\.png\b)[\w\-.()]*\w[\w\-.()]*"
    r"\.(webp|png|jpe?g|gif|bmp|tiff?|heic|heif|avif)(?![\w])", re.IGNORECASE)
# A URL may carry a bracketed IPv6 host («http://[2001:db8::1]/a»); any other
# "]" ends it.
_URL_RE = re.compile(
    r"https?://(?=[^\s<>\"'\)\]])"
    r"(?:[^\s<>\"'\)\]\[/?#]*@)?(?:\[[0-9A-Za-z:.%_~\-]*\])?"
    # the token strict mode leaves in a URL belongs to it, bracket included
    r"(?:\[removed\]|[^\s<>\"'\)\]])*", re.IGNORECASE)
# Wallet summaries use a fixed display format, even for letter-only prefixes.
_WALLET_SUMMARY_RE = re.compile(
    r"(?<=· )(?:[A-Za-z0-9]{12}|0x[0-9a-fA-F]{8})…[A-Za-z0-9]{6}(?![A-Za-z0-9])")
# Older Partial exports may already contain six-plus-four wallet previews.
_WALLET_PREVIEW_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:[T13LMDr][A-Za-z0-9]{5}|bc1[a-z0-9]{3}|ltc1[a-z0-9]{2}|"
    r"0x[0-9a-fA-F]{4})…[A-Za-z0-9]{4}(?![A-Za-z0-9])")
# A wallet or similar identifier shortened for display («TR7NHqjeKQxG…gjLj6t»).
# It needs a digit, so that ordinary words before an ellipsis do not match.
_SHORTENED_ID_RE = re.compile(
    r"(?<![A-Za-z0-9])(?=[A-Za-z]*\d)[A-Za-z0-9]{8,}…[A-Za-z0-9]{4,8}"
    r"(?![A-Za-z0-9])")
_EMAIL_ENCODED_RE = re.compile(
    r"([A-Za-z0-9._%+\-]{1,64})(?:%40|&#0*64;|&#x0*40;|@)"
    r"([A-Za-z0-9.\-]+\.[A-Za-z]{2,})", re.IGNORECASE)
_EMAIL_OBFUSCATED_RE = re.compile(
    r"([A-Za-z0-9._%+\-]{1,64})\s*(?:\[at\]|\(at\)|\{at\}|\bat\b)\s*"
    r"([A-Za-z0-9\-]+(?:\s*(?:\[dot\]|\(dot\)|\bdot\b|\.)\s*"
    r"[A-Za-z0-9\-]+)+)", re.IGNORECASE)
_IBAN_RE = re.compile(
    r"(?<![A-Za-z0-9])([A-Za-z]{2}\d{2}(?:(?:[ \-]|%20)?[A-Za-z0-9]{4}){2,7}"
    r"(?:(?:[ \-]|%20)?[A-Za-z0-9]{1,3})?)(?![A-Za-z0-9])")
_ONION_RE = re.compile(r"[a-z2-7]{16,56}(?:\.|%2E)onion\b", re.IGNORECASE)
# Identifiers end where letters and digits end. "\b" would treat "_" as part
# of the word and miss «wallet_0x…» or «VIN_…» in file names and slugs.
_START, _END = r"(?<![^\W_])", r"(?![^\W_])"
_ETH_RE = re.compile(_START + r"0x[0-9a-fA-F]{40}" + _END)
_BTC_RE = re.compile(
    _START + r"(?:bc1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{11,71}|"
    r"[13][a-km-zA-HJ-NP-Z1-9]{25,34})" + _END, re.IGNORECASE)
# TRON, LTC, DOGE and XRP addresses. The shape alone would also match ordinary
# strings, so a candidate is masked only when its checksum holds.
_CHAIN_CANDIDATE_RE = re.compile(
    _START + r"(?:[TLMDr][1-9A-HJ-NP-Za-km-z]{24,34}|"
    r"ltc1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{11,71})" + _END)


def _is_chain_address(token: str) -> bool:
    # Imported here: the lookup module pulls in every source of the app.
    from .lookups import classify_wallet
    return classify_wallet(token) in ("trx", "ltc", "doge", "xrp")


_VIN_RE = re.compile(_START + r"[A-HJ-NPR-Z0-9]{17}" + _END)
# A dot next to an address only continues it when a digit is on its other
# side: the full stop of a sentence must not hide it (FIX-18).
_IPV4_RE = re.compile(r"(?<!\d)(?<!\d\.)(\d{1,3})\.(\d{1,3})\.(\d{1,3})\."
                      r"(\d{1,3})(?!\d|\.\d)")
# A whole run of address characters with at least two colons; punctuation that
# touches the address is peeled off by _split_ipv6 (FIX-18).
_IPV6_CANDIDATE_RE = re.compile(
    r"(?<![0-9A-Fa-f:.])(?=[0-9A-Fa-f.]*:[0-9A-Fa-f.]*:)[0-9A-Fa-f:.]+")


def _is_ipv6(value: str) -> bool:
    import ipaddress
    try:
        return isinstance(ipaddress.ip_address(value),
                          ipaddress.IPv6Address)
    except ValueError:
        return False


def _split_ipv6(token: str) -> tuple[str, str, str] | None:
    """``(before, address, after)`` for the longest IPv6 address in a
    candidate run, once surrounding ":"/"." (or a trailing port) are set
    aside; None when there is no address."""
    lead = len(token) - len(token.lstrip(":."))
    tail = len(token.rstrip(":."))
    spans = sorted(((i, j) for i in range(lead + 1)
                    for j in range(max(tail, i + 1), len(token) + 1)),
                   key=lambda span: (span[0] - span[1], span[0]))
    for i, j in spans:
        address = token[i:j]
        if not _is_ipv6(address):
            continue
        # Peeling punctuation must not invent an address: «:::» is not «::»,
        # and the end of «note:::» is not «e::».
        if not address.strip(":") and token.rstrip(".") != "::":
            continue
        if token[j:].startswith(":") and address.endswith("::") \
                and not re.search(r"\d|[0-9A-Fa-f]{3}", address):
            continue
        return token[:i], address, token[j:]
    shorter = re.sub(r"(?::\d{1,5}|\.[0-9A-Fa-f]*)[:.]*$", "", token)
    if shorter != token:
        found = _split_ipv6(shorter)
        if found:
            return found[0], found[1], found[2] + token[len(shorter):]
    return None


# Canonical plates are always «<supported country>:<plate>» (plate.COUNTRIES).
# Matching any two letters also flagged fragments of search operators such as
# «site:» that a PDF layout wraps as «si»/«te:linkedin.com».
_PLATE_CANON_RE = re.compile(
    _START + r"(?:" + "|".join(sorted(_PLATE_COUNTRIES))
    + r"):([A-Za-z0-9]{4,10})" + _END,
    re.IGNORECASE)
_PLATE_RE = re.compile(
    r"(?<![A-Za-zΑ-Ωα-ω0-9])([A-Za-zΑ-Ωα-ω]{3})[\s\-]?(\d{4})"
    r"(?![0-9])")
_TAX_RE = re.compile(
    _START + r"(?:(?:EL|GR)\d{9}|(?:DE|FR|IT|ES|NL|BE|AT|CY|BG|RO|PL|GB)"
    r"\d{8,12})" + _END)
_PHONE_INTL_RE = re.compile(
    r"(?:%2B|\+|00)(\d{1,3})[\s\-.]?(\d[\d\s\-.]{6,14}\d)(?!\d)")
_PHONE_GR_RE = re.compile(
    r"(?<!\d)(?:69\d|2\d{2})[\s\-.]?\d{3}[\s\-.]?\d{4}(?!\d)")
_WAME_RE = re.compile(r"(wa\.me/|api\.whatsapp\.com/send\?phone=)(\d{10,15})",
                      re.IGNORECASE)
_LONG_DIGITS_RE = re.compile(r"(?<![0-9A-Fa-f])\d{10,15}(?![0-9A-Fa-f])")
_HANDLE_RE = re.compile(r"(?<![A-Za-z0-9._%+\-*])@([A-Za-z0-9._]{2,64})\b")
_COORD_PAIR_RE = re.compile(
    r"(?<!\d)(?<!\d\.)(-?\d{1,2}\.\d{3,})\s*,\s*(-?\d{1,3}\.\d{3,})"
    r"(?!\d|\.\d)")
_MAC_RE = re.compile(
    _START + r"(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}" + _END)


# Parameter names of the search and profile links the tool builds. They are
# fixed vocabulary, so the username «id» does not "survive" in «?id=i***».
_URL_PARAMETER_RE = re.compile(
    r"(?:(?<=[?&])|(?<=&amp;))"
    r"(?:id|u|q|s|p|v|user|username|name|query|search|text)(?==)")


def _iban_compact(value: str) -> str:
    return re.sub(r"[\s\-]|%20", "", value, flags=re.IGNORECASE).upper()


# ISO 13616 mod-97 checksum.
def _iban_valid(compact: str) -> bool:
    if not (15 <= len(compact) <= 34) or not re.fullmatch(
            r"[A-Z]{2}\d{2}[A-Z0-9]+", compact):
        return False
    rearranged = compact[4:] + compact[:4]
    digits = "".join(str(int(c, 36)) if c.isalpha() else c
                     for c in rearranged)
    return int(digits) % 97 == 1


# Decides whether a value should be masked as an IBAN.
def _iban_candidate(value: str) -> bool:
    compact = _iban_compact(value)
    if _iban_valid(compact):
        return True
    # Formatted (grouped) IBAN-shaped values are masked even when the
    # checksum fails (typo in source must not leak); a bare compact
    # string needs a valid checksum so hashes/IDs are left alone.
    grouped = bool(re.search(r"[\s\-]|%20", value))
    return grouped and 15 <= len(compact) <= 34 and bool(
        re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]+", compact))


def _username_pattern(user: str) -> str:
    """Username with any of - _ . space as separator (filenames/URLs)."""
    parts = [re.escape(p) for p in re.split(r"[-_. ]+", user) if p]
    return r"[-_. ]+".join(parts) if len(parts) > 1 else re.escape(user)


# Usernames this long are distinctive enough to be matched *inside* longer
# tokens and with their separators dropped: username-candidate variants such
# as «thejohndoe42», «johndoe42gr» or «john_doe42_official» reveal the target.
_LOOSE_USERNAME_MIN = 6


def _username_regex(user: str):
    """Compiled matcher for a known username (see _LOOSE_USERNAME_MIN)."""
    parts = [re.escape(p) for p in re.split(r"[-_. ]+", user) if p]
    if len("".join(re.split(r"[-_. ]+", user))) >= _LOOSE_USERNAME_MIN:
        return re.compile(r"[-_. ]*".join(parts), re.IGNORECASE)
    return re.compile(r"(?<![A-Za-z0-9])" + _username_pattern(user) +
                      r"(?![A-Za-z0-9])", re.IGNORECASE)


# Target types that strict mode removes from every place they reappear
# (FIX-19); the other identifier types are recognised by their own shape.
_STRICT_TARGET_TYPES = ("domain", "hash")

# Generated target labels can survive without their parent investigation.
_TARGET_LINE = re.compile(r"^[ \t]*(company|person):[ \t]+([^\r\n]+)", re.I | re.M)


def _url_target_host(value: str) -> str:
    """Host that strict mode removes for a URL target (FIX-22); «www.» is
    dropped so the bare host is matched too.  IP literals are left to the IP
    detector."""
    try:
        host = urlsplit(value if "//" in value else "//" + value).hostname
    except ValueError:
        return ""
    host = (host or "").removeprefix("www.").rstrip(".")
    if "." not in host or ":" in host or _IPV4_RE.fullmatch(host):
        return ""
    return host


_LEI = re.compile(r"(?<![A-Z0-9])[0-9A-Z]{4}00[0-9A-Z]{12}[0-9]{2}(?![A-Z0-9])", re.I)
_REGISTER = re.compile(r"\bHR[AB][ -]*\d+\b", re.I)


_LEGAL_FORMS = frozenset(
    "ag ae sa se gmbh ltd limited inc incorporated llc llp plc corp corporation "
    "bv nv sarl sas spa srl kg co αε ικε επε οε εε".split())


# Initials and connectives identify nobody on their own: «i.d.OPf.» must not
# turn the ordinary words "id" and "did" into parts of a company name.
_GLUE_WORDS = frozenset(
    "de da di del el al la le van von der bin of the and for und in an am im zu "
    "του της των και".split())


def _token(words: set) -> str:
    """Atomic alternation of ``words``, longest first."""
    return "(?>" + "|".join(map(re.escape, sorted(words, key=len, reverse=True))) + ")"


def _token_run(words: set, sep: str, length: int) -> str:
    """Two to ``length + 1`` name tokens written together, in any order, at
    least one of which is distinctive (not an initial or connective)."""
    glue = {w for w in words if len(w) == 1 or w.casefold() in _GLUE_WORDS}
    distinctive = words - glue
    if not distinctive:
        return ""
    # Atomic tokens and possessive separators bound work for joined strings.
    any_token, anchor = _token(words), _token(distinctive)
    run = rf"{anchor}(?:{sep}{any_token}){{1,{length}}}+"
    if glue:
        run = rf"(?:{run}|(?:{_token(glue)}{sep}){{1,{length}}}{anchor}(?:{sep}{any_token}){{0,{length}}}+)"
    return run


def _company_pattern(value: str) -> str:
    """Match runs of target tokens without enumerating their permutations."""
    parts = re.findall(r"[^\W_]+", value)
    # Dotted company forms (A.G., S.A., Ι.Κ.Ε.) also occur without dots.
    for size in (4, 3, 2):
        suffix = "".join(parts[-size:])
        if len(parts) > size and len(suffix) == size and suffix.casefold() in _LEGAL_FORMS:
            parts[-size:] = [suffix]
            break
    sep = r"(?:[\s,\-_.+]|%20)*+"
    original = sep.join(re.escape(p) for p in re.split(r"[\s\-_.+]+", value) if p)
    if not parts:
        return original
    # Keep legal forms in the match, but never require them or mask them alone.
    core = parts[:]
    while len(core) > 1 and core[-1].casefold() in _LEGAL_FORMS:
        core.pop()
    words = set(parts)
    words.update(entity_resolution.name_key(value).split())
    words.update(source_items.name_key(value).split())
    variants = darkweb.name_variants(value)
    words.update(variants[0].split())
    run = _token_run(words, sep, max(1, len(parts) - 1))
    forms = [original, *([run] if run else []), re.escape(value.casefold())]
    # Preserve the exact outputs of the query generator even for punctuation
    # or overlapping token prefixes that a greedy token scan cannot segment.
    forms.extend(sep.join(map(re.escape, variant.split()))
                 for variant in variants if variant.strip())
    if len(core) == 1:
        forms.append(re.escape(core[0]))
        forms.append(re.escape(darkweb.name_variants(core[0])[0]))
    else:
        first, last = map(re.escape, (core[0], core[-1]))
        forms.extend((first + sep + re.escape(core[-1][0]),
                      re.escape(core[0][0]) + sep + last,
                      last + sep + re.escape(core[0][0])))
    return r"(?:the)?(?:" + "|".join(forms) + r")(?:123|1|_official|_?gr)?"


def _target_regex(value: str, kind: str):
    """Matcher for a known company/domain/hash target."""
    if kind == "company":
        body = _company_pattern(value)
    else:
        body = re.escape(value.rstrip("."))
    if kind == "hash":
        return re.compile(r"(?<![0-9A-Fa-f])" + body + r"(?![0-9A-Fa-f])",
                          re.IGNORECASE)
    edge = r"(?<![^\W_])" if kind == "company" else r"(?<![^\W_])(?<!-)"
    end = r"(?![^\W_])" if kind == "company" else r"(?![^\W_])(?!-)"
    return re.compile(edge + body + end, re.IGNORECASE)


# The national form of a phone number («(202) 555-0188», «21 0765 4321») has no
# shape of its own, so it is recognised by the digits of an already known
# number (FIX-26), however they are grouped.
_NATIONAL_LABELS = ("εθνική μορφή", "national format")
_PHONE_SEP = (r"(?:[\s()\[\].\-/_+\u2010-\u2015]|%20|%28|%29|%2D|%2E)*")


def _national_digits(value: str) -> str:
    """Digits of the national form of a phone number, "" when unknown.
    A number without country code is read as Greek, like the lookup does."""
    raw = value.strip()
    if raw.startswith("00"):
        raw = "+" + raw[2:]
    try:
        number = phonenumbers.parse(raw, "GR")
    except phonenumbers.NumberParseException:
        return ""
    if not phonenumbers.is_possible_number(number):
        return ""
    return re.sub(r"\D", "", phonenumbers.format_number(
        number, phonenumbers.PhoneNumberFormat.NATIONAL))


def _phone_regex(digits: str):
    """Matcher for a known national number, any grouping or URL encoding."""
    return re.compile(
        r"(?:(?<!\d)|(?<=%22)|(?<=%28))\(?" + _PHONE_SEP.join(digits)
        + r"(?!\d)", re.IGNORECASE)


def _mask_first(value: str) -> str:
    value = value.strip()
    return (value[:1] + "***") if value else value


def _mask_name(value: str) -> str:
    parts = [p for p in re.split(r"\s+", value.strip()) if p]
    if not parts:
        return value
    return " ".join(p[:1] + "***" for p in parts)


class Redactor:
    """One redaction pass over an export structure (or plain text)."""

    def __init__(self, mode: str, known_usernames=(), known_names=()):
        if mode not in PROTECTION_MODES:
            raise InvalidProtectionError(
                "Protection must be one of: standard, partial, strict.")
        self.mode = mode
        self.demo_case = False
        self.categories: Counter = Counter()
        self.masked_fields = 0
        self._target_patterns = {}
        self._username_patterns: dict[str, re.Pattern] = {}
        self.known_usernames = {str(u).strip() for u in known_usernames
                                if str(u).strip()}
        self.known_names = {str(n).strip() for n in known_names
                            if str(n).strip()}
        self.known_targets: dict[str, str] = {}  # value -> type
        self.known_phones: set[str] = set()  # national-form digits
        self.persons = PersonNames()  # targets of person investigations

    # ------------------------------------------------------------ context
    def _learn_company(self, value: str) -> None:
        name = value.strip()
        if self.mode != "standard" and len(name) >= 2 and re.search(r"[^\s_.+\-]", name):
            self.known_targets[name] = "company"

    def _registry_context(self, row, typ):
        value = str(row.get("value") or "")
        parts = value.split(" · ")
        identifiers = []
        if row.get("module") == "gleif" and len(parts) >= 2 and parts[1].startswith("LEI "):
            self.known_targets.setdefault(parts[0], "registry")
            for word in parts[0].split():
                if len(word) >= 4 and word.casefold() not in _LEGAL_FORMS:
                    self.known_targets.setdefault(word, "registry_word")
            identifiers.append(parts[1][4:])
            identifiers.extend(part[2:] for part in parts[2:] if part.startswith("№ "))
        if row.get("module") == "ted":
            if len(parts) >= 3:
                self._learn_company(parts[1])
            url = str(row.get("url") or "")
            if "/detail/" in url:
                identifiers.append(unquote(url.rsplit("/", 1)[-1]))
        if "(ΑΔΑ: " in value:
            identifiers.append(value.rsplit("(ΑΔΑ: ", 1)[1].rstrip(")"))
        if typ == "taxid" or "ΑΦΜ δίπλα" in str(row.get("label") or ""):
            identifiers.append(str(row.get("target") or value))
        for key in ("lei", "registeredAs", "tax_id", "vat_number", "registration_number"):
            if isinstance(row.get(key), str):
                identifiers.append(row[key])
        for item in identifiers:
            if len(item.strip()) >= 3:
                self.known_targets[item.strip()] = "registry"

    def _learn_url_target(self, value: str) -> None:
        host = _url_target_host(value.strip())
        if host:
            self.known_targets.setdefault(host, "domain")

    def _learn_phone(self, digits: str) -> None:
        # Shorter runs would collide with ordinary numbers.
        if 7 <= len(digits) <= 15:
            self.known_phones.add(digits)

    def collect_context(self, value) -> None:
        """Learn investigator usernames/names + username targets so they
        are scrubbed wherever they reappear in the export.  Phone numbers
        are learned too, so their national form is recognised."""
        if isinstance(value, dict):
            typ = str(value.get("type") or "").lower()
            if self.mode != "standard":
                self._registry_context(value, typ)
            if typ == "darkweb" and value.get("selector_type") in ("person", "company"):
                typ = value["selector_type"]
            # Protect URL targets and manually recorded sources, not all result links.
            if self.mode == "strict":
                if isinstance(value.get("finding_url"), str):
                    self._learn_url_target(value["finding_url"])
                if typ == "url" and isinstance(value.get("target"), str):
                    self._learn_url_target(value["target"])
                # the run's audit row outlives a deleted investigation
                if value.get("action") == "investigation_run" \
                        and str(value.get("details") or "").startswith("url: "):
                    self._learn_url_target(value["details"][5:])
            if str(value.get("label") or "").strip().lower() \
                    in _NATIONAL_LABELS:
                self._learn_phone(
                    re.sub(r"\D", "", str(value.get("value") or "")))
            # the run's audit row outlives a deleted investigation
            if value.get("action") == "investigation_run" \
                    and str(value.get("details") or "").startswith("phone: "):
                self._learn_phone(_national_digits(value["details"][7:]))
            for key, item in value.items():
                if isinstance(item, str) and item.strip():
                    if _TYPE_CATEGORY.get(typ) == "name" \
                            and key in ("target", "value"):
                        self.persons.add(item)
                    if _TYPE_CATEGORY.get(typ) == "phone" \
                            and key in ("target", "value"):
                        self._learn_phone(_national_digits(item))
                    if key in _INVESTIGATOR_KEYS:
                        if " " in item.strip():
                            self.known_names.add(item.strip())
                        else:
                            self.known_usernames.add(item.strip())
                    if typ == "username" and key in ("target", "value"):
                        self.known_usernames.add(item.strip().lstrip("@"))
                    if typ == "person" and key in ("target", "value"):
                        self.known_names.add(item.strip())
                    if typ == "company" and key in ("target", "value"):
                        self._learn_company(item)
                    elif self.mode == "strict" and key in ("target", "value") \
                            and typ in _STRICT_TARGET_TYPES \
                            and len(item.strip()) >= 2:
                        self.known_targets[item.strip()] = typ
                self.collect_context(item)
        elif isinstance(value, (list, tuple)):
            for item in value:
                self.collect_context(item)
        elif isinstance(value, str) and self.mode != "standard" and ":" in value:
            for kind, target in _TARGET_LINE.findall(value):
                if kind.lower() == "company":
                    self._learn_company(target)
                else:
                    self.persons.add(target)
                    name = target.partition("|")[0].strip()
                    if len(name.split()) > 1:
                        self.known_names.add(name)

    # ------------------------------------------------------------- summary
    def summary(self, legacy_redacted: bool = False) -> dict:
        return {
            "protection": self.mode,
            "redacted": is_redacted(self.mode),
            "legacy_redacted": bool(legacy_redacted),
            "masked_fields": self.masked_fields,
            "categories": dict(sorted(self.categories.items())),
            "investigator_handling": {"standard": "visible",
                                  "partial": "masked",
                             "strict": "removed"}[self.mode],
            "screenshots_excluded": is_redacted(self.mode),
            "coordinates": {"standard": "exact", "partial": "rounded-2dp",
                            "strict": "rounded-1dp"}[self.mode],
            "validation": "passed" if is_redacted(self.mode) else "n/a",
            "note": ("Legacy redacted=true is treated as protection=strict."
                     if legacy_redacted else
                     "Identifiers handled per protection mode; "
                     "stored data unchanged."),
        }

    def _count(self, category: str, n: int = 1) -> None:
        if n:
            self.categories[category] += n

    # ------------------------------------------------------- typed values
    def redact_typed(self, value, category: str):
        if not isinstance(value, str) or not value.strip():
            return value
        if self.mode == "standard" or (category == "hash"
                                       and self.mode != "strict"):
            return value
        text = value.strip()
        if category == "url":
            return self.redact_url(text)
        if category == "filename":
            return self.redact_filename(text)
        if self.mode == "strict" or category == "wallet":
            if category == "domain":
                self._count("domain")
                return "[domain removed]"
            self._count(category)
            return f"[{category} removed]"
        # partial
        masked = self.redact_text(text)
        if masked != text:
            return masked
        self._count(category)
        if category == "name":
            return _mask_name(text)
        if category == "domain":
            return text  # domain alone stays visible in partial mode
        if category == "address":
            return re.sub(r"\d+", "***", text)
        return _mask_first(text.lstrip("@"))

    # Masks identifiers inside file names while keeping the extension.
    def redact_filename(self, name: str) -> str:
        if self.mode == "standard" or not name:
            return name
        base = name.replace("\\", "/").rsplit("/", 1)[-1]
        base = self._scrub_targets(self._decode_names(base))
        stem, dot, ext = base.rpartition(".")
        if not dot or len(ext) > 10 or " " in ext or self.persons.found_in(ext):
            stem, ext = base, ""
        if self.mode == "strict":
            self._count("filename")
            return "[file removed]" + ("." + ext if ext else "")
        masked = self.redact_text(stem).replace(" ", "-")
        if masked != stem:
            self._count("filename")
        return masked + ("." + ext if ext else "")

    # URLs can carry identifiers in path or query. "partial" masks them;
    # "strict" removes more, including the archived target of Wayback links.
    def redact_url(self, url: str) -> str:
        if self.mode == "standard" or not url:
            return url
        text = url.strip()
        wayback = _WAYBACK_RE.search(text)
        if wayback and "web.archive.org" in text.lower():
            head = text[:wayback.end()]  # keeps the timestamp intact
            rest = text[wayback.end():]
            if self.mode == "strict":
                self._count("url")
                return head + "[removed]"
            return head + self.redact_url(rest) if rest.startswith(
                ("http://", "https://")) else head + self.redact_text(rest)
        try:
            parts = urlsplit(text)
            port = parts.port
        except ValueError:
            return self._redact_malformed_url(text)
        if not parts.netloc:
            return self._redact_malformed_url(text)
        host = parts.hostname or ""
        # A bare IP / onion host is itself an identifier.
        host_out = host
        if ":" in host:  # IPv6 literal: the mask must stay a parseable host
            first = host.split(":")[0]
            host_out = "[removed]" if self.mode == "strict" else \
                (f"{first}." if first else "") + "ipv6.masked"
            self._count("ip")
        elif _IPV4_RE.fullmatch(host) or host.endswith(".onion"):
            host_out = self.redact_text(host)
            if self.mode == "strict":
                host_out = "[removed]"
        else:
            # A profile host can carry the target itself
            # (https://<username>.tumblr.com/): scrub known identifiers
            # from the host labels as well, in partial and strict mode.
            # Brackets are illegal in a host name (urlsplit would read an
            # IPv6 literal), so strict uses a bracket-free token.
            host_out = self._scrub_persons(self._scrub_known(
                self._scrub_targets(self._decode_names(host), "redacted"))).replace(REMOVED,
                                                                "redacted")
        if port:
            host_out = f"{host_out}:{port}"
        if self.mode == "strict":
            self._count("url")
            return urlunsplit((parts.scheme, host_out, "/[removed]",
                               "", ""))
        segments = []
        raw_segments = parts.path.split("/")
        host_l = host.lower().removeprefix("www.")
        for i, seg in enumerate(raw_segments):
            decoded = unquote(seg)
            prev = raw_segments[i - 1].lower() if i else ""
            profile_seg = (
                prev in ("user", "users", "profile", "profiles", "u")
                or decoded.startswith("@")
                or (host_l in _SOCIAL_HOSTS and i == 1 and decoded
                    and "." not in decoded))
            if decoded and profile_seg:
                masked = _mask_first(decoded.lstrip("@"))
                segments.append("@" + masked if decoded.startswith("@")
                                else masked)
                self._count("username")
            elif decoded:
                segments.append(quote(self.redact_text(decoded),
                                      safe=":@-._~!$&'()*+,;="))
            else:
                segments.append(seg)
        query = ""
        if parts.query:
            pairs = []
            for pair in parts.query.split("&"):
                k, eq, v = pair.partition("=")
                if eq:
                    k = self._scrub_persons(self._scrub_targets(self._decode_names(k)))
                if eq and k.lower() in _SENSITIVE_QUERY_KEYS:
                    pairs.append(k + "=" + quote(
                        self.redact_text(unquote(v)), safe="*@"))
                elif eq:
                    pairs.append(k + "=" + quote(
                        self.redact_text(unquote(v)), safe="*:@-._~"))
                else:
                    pairs.append(self._scrub_persons(self._scrub_targets(self._decode_names(pair))))
            query = "&".join(pairs)
        # userinfo (user:pass@) never survives partial/strict.
        return urlunsplit((parts.scheme, host_out, "/".join(segments),
                           query, ""))

    def _redact_malformed_url(self, text: str) -> str:
        """Something that looks like a URL but cannot be parsed.

        The part after the scheme is masked as plain text; passing the whole
        string to ``redact_text`` would find the URL again and never return.
        """
        scheme, separator, rest = text.partition("://")
        if not separator:
            return self.redact_text(text)
        if self.mode == "strict":
            self._count("url")
            return scheme + separator + REMOVED
        return scheme + separator + self.redact_text(rest)

    def _target_pattern(self, value, kind):
        key = (value, kind)
        if key not in self._target_patterns:
            self._target_patterns[key] = _target_regex(value, kind)
        return self._target_patterns[key]

    def _decode_names(self, text):
        """Decode nested escapes only when they hide a name in free text."""
        if "%" not in text or not (self.persons or self.known_targets):
            return text
        decoded = text
        for _ in range(4):
            candidate = unquote(decoded)
            if candidate == decoded:
                break
            decoded = candidate
        if decoded != text and (self.persons.found_in(decoded) or any(
                self._target_pattern(value, kind).search(decoded)
                for value, kind in self.known_targets.items() if kind in ("company", "registry", "registry_word")) or _LEI.search(decoded) or _REGISTER.search(decoded)):
            return decoded
        return text

    def _scrub_targets(self, text: str, token: str | None = None) -> str:
        """Mask known companies and, in Strict, domain and hash targets."""
        for pattern in (_LEI, _REGISTER):
            text, hits = pattern.subn(token or "[registry removed]", text)
            self._count("registry", hits)
        for value, kind in sorted(self.known_targets.items(),
                                  key=lambda kv: (kv[1] == "registry_word", -len(kv[0]))):
            replacement = _mask_first(value) if self.mode == "partial" else f"[{kind} removed]"
            text, n = self._target_pattern(value, kind).subn(token or replacement, text)
            self._count(kind, n)
        return text

    def _scrub_persons(self, text: str) -> str:
        """Mask/remove every word or username that spells a target person."""
        text, hits = self.persons.replace(
            text, (lambda _run: REMOVED) if self.mode == "strict"
            else _mask_first)
        self._count("name", hits)
        return text

    def _scrub_phones(self, text: str) -> str:
        """Mask/remove the national form of every known phone number."""
        for digits in sorted(self.known_phones, key=len, reverse=True):
            text, n = _phone_regex(digits).subn(
                "[phone removed]" if self.mode == "strict"
                else digits[:3] + " *** **" + digits[-2:], text)
            self._count("phone", n)
        return text

    def _username_pattern_for(self, user: str):
        # Keep compiled patterns local to this export, including late arrivals.
        if user not in self._username_patterns:
            self._username_patterns[user] = _username_regex(user)
        return self._username_patterns[user]

    def _scrub_known(self, text: str) -> str:
        """Mask/remove every known investigator name and target username
        (any separator, case-insensitive) in ``text``."""
        strict = self.mode == "strict"
        out = text

        def sub(pattern, repl, category, s):
            def _repl(m):
                new = repl(m)
                if new != m.group(0):
                    self._count(category)
                return new
            return pattern.sub(_repl, s)

        for name in sorted(self.known_names, key=len, reverse=True):
            out = sub(re.compile(re.escape(name), re.IGNORECASE),
                      lambda m: REMOVED if strict else _mask_name(m.group(0)),
                      "investigator", out)
        def mask_username(m):
            # Never leave the tail of a person's name behind («…ovich»):
            # the person pass masks those words whole.
            if self.persons.cut_by(m.string, m.start(), m.end()):
                return m.group(0)
            return REMOVED if strict else _mask_first(m.group(0))

        for user in sorted(self.known_usernames, key=len, reverse=True):
            if len(user) < 2:
                continue
            out = sub(self._username_pattern_for(user), mask_username, "username", out)
        return out

    # ------------------------------------------------------------ free text
    def redact_text(self, text: str) -> str:
        if self.mode == "standard" or not isinstance(text, str) or not text:
            return text
        strict = self.mode == "strict"
        protected: list[str] = []

        def protect(match):
            protected.append(match.group(0))
            return f"\ue000{len(protected) - 1}\ue001"

        out = text

        def sub(pattern, repl, category, s):
            def _repl(m):
                new = repl(m)
                if new != m.group(0):
                    self._count(category)
                return new
            return pattern.sub(_repl, s)

        # URLs first (their internals are handled field-aware), then
        # protect Wayback timestamps / hashes / dates from digit masking.
        out = _URL_RE.sub(lambda m: self.redact_url(m.group(0)), out)

        out = sub(_WALLET_SUMMARY_RE, lambda m: "[wallet removed]", "wallet", out)

        def _protect_wayback(m):
            protected.append(m.group(2))
            return (m.group(1) + f"\ue000{len(protected) - 1}\ue001"
                    + m.group(3))

        out = _WAYBACK_RE.sub(_protect_wayback, out)
        if strict:
            out = sub(_MEDIA_NAME_RE,
                      lambda m: "[file removed]." + m.group(1), "filename", out)
        out = self._scrub_targets(self._decode_names(out))  # before hashes are set aside
        out = _SHA_RE.sub(protect, out)
        out = _UUID_RE.sub(protect, out)
        out = _DATE_RE.sub(protect, out)
        out = _HTTP_DATE_RE.sub(protect, out)
        # Known investigator/target usernames + names, any separator.
        out = self._scrub_known(out)
        out = self._scrub_phones(out)
        # E-mail: encoded/obfuscated first, then plain.
        out = sub(_EMAIL_ENCODED_RE,
                  lambda m: "[email removed]" if strict else
                  f"{m.group(1)[:1]}***@{m.group(2)}", "email", out)
        out = sub(_EMAIL_OBFUSCATED_RE,
                  lambda m: "[email removed]" if strict else
                  f"{m.group(1)[:1]}***@"
                  + re.sub(r"\s*(?:\[dot\]|\(dot\)|\bdot\b)\s*", ".",
                           m.group(2), flags=re.IGNORECASE),
                  "email", out)
        # IBAN formatted/unformatted (checksum or grouped shape).
        def _iban(m):
            if not _iban_candidate(m.group(1)):
                return m.group(0)
            compact = _iban_compact(m.group(1))
            return "[iban removed]" if strict else (
                f"{compact[:4]} **** **** **** {compact[-4:]}")
        out = sub(_IBAN_RE, _iban, "iban", out)
        out = sub(_ONION_RE,
                  lambda m: "[onion removed]" if strict else
                  m.group(0)[:6] + "…onion", "onion", out)
        # Both protected modes remove wallet identifiers in free text.
        for pattern in (_ETH_RE, _BTC_RE, _WALLET_PREVIEW_RE, _SHORTENED_ID_RE):
            out = sub(pattern, lambda m: "[wallet removed]", "wallet", out)

        def _chain_address(m):
            return "[wallet removed]" if _is_chain_address(m.group(0)) else m.group(0)

        out = sub(_CHAIN_CANDIDATE_RE, _chain_address, "wallet", out)
        out = sub(_MAC_RE, lambda m: "[mac removed]" if strict else
                  m.group(0)[:8] + ":**:**:**", "mac", out)
        def _ipv6(m):
            found = _split_ipv6(m.group(0))
            if not found:
                return m.group(0)
            before, address, after = found
            masked = "[ip removed]" if strict else \
                address.split(":")[0] + ":****"
            # what stays around a mask must not read as «::» itself
            before = re.sub(r":{2,}", ":", before)
            after = re.sub(r":{2,}", ":", after)
            if before.endswith(":") and masked.startswith(":"):
                masked = "*" + masked
            return before + masked + after
        out = sub(_IPV6_CANDIDATE_RE, _ipv6, "ip", out)

        def _ipv4(m):
            if any(int(g) > 255 for g in m.groups()):
                return m.group(0)
            return "[ip removed]" if strict else \
                f"{m.group(1)}.{m.group(2)}.*.*"
        out = sub(_IPV4_RE, _ipv4, "ip", out)
        out = sub(_PLATE_CANON_RE,
                  lambda m: "[plate removed]" if strict else
                  m.group(0)[:5] + "***" + m.group(0)[-2:], "plate", out)
        out = sub(_PLATE_RE,
                  lambda m: "[plate removed]" if strict else
                  f"{m.group(1)}-***{m.group(2)[-2:]}", "plate", out)
        out = sub(_VIN_RE, lambda m: "[vin removed]" if strict else
                  m.group(0)[:3] + "************" + m.group(0)[-2:],
                  "vin", out)
        out = sub(_TAX_RE, lambda m: "[taxid removed]" if strict else
                  m.group(0)[:4] + "*****" + m.group(0)[-2:], "taxid", out)
        out = sub(_WAME_RE, lambda m: m.group(1) +
                  ("[phone removed]" if strict else
                   m.group(2)[:3] + " *** **" + m.group(2)[-2:]),
                  "phone", out)

        def _phone_partial(digits: str) -> str:
            return digits[:3] + " *** **" + digits[-2:]

        out = sub(_PHONE_INTL_RE,
                  lambda m: "[phone removed]" if strict else
                  "+" + m.group(1) + " " + _phone_partial(
                      re.sub(r"\D", "", m.group(2))), "phone", out)
        out = sub(_PHONE_GR_RE,
                  lambda m: "[phone removed]" if strict else
                  _phone_partial(re.sub(r"\D", "", m.group(0))),
                  "phone", out)
        out = sub(_COORD_PAIR_RE,
                  lambda m: "[coordinates removed]" if strict else
                  f"{float(m.group(1)):.2f}, {float(m.group(2)):.2f}",
                  "coordinates", out)
        out = sub(_HANDLE_RE,
                  lambda m: "[username removed]" if strict else
                  "@" + _mask_first(m.group(1)), "username", out)
        out = sub(_LONG_DIGITS_RE,
                  lambda m: "[phone removed]" if strict else
                  _phone_partial(m.group(0)), "phone", out)
        # Last, so that e-mails and handles are recognised by their shape
        # before parts of them are masked as a name.
        out = self._scrub_persons(out)
        for i, original in enumerate(protected):
            out = out.replace(f"\ue000{i}\ue001", original)
        # A later mask can expose a company boundary (e.g. Name***Siemens).
        # Check the final text, including restored and encoded fragments.
        if out != text and self.known_targets:
            out = self._scrub_targets(self._decode_names(out))
        return out

    # ------------------------------------------------------------ structure
    def redact_structure(self, value, _key: str = ""):
        """Deep-copy ``value`` applying field-aware redaction."""
        if isinstance(value, dict):
            return self._redact_dict(value)
        if isinstance(value, (list, tuple)):
            return [self.redact_structure(v, _key) for v in value]
        if isinstance(value, str):
            return self._redact_leaf(value, _key)
        return value

    # Masks one value, choosing the rule from the name of its field.
    def _redact_leaf(self, value: str, key: str):
        k = key.lower()
        if _is_secret_key(k):
            if value:
                self._count("secret")
                self.masked_fields += 1
            return ""
        if self.mode == "standard":
            return value
        if k.startswith("_"):  # internal paths never leave in redacted mode
            if value:
                self.masked_fields += 1
            return ""
        if k in _INVESTIGATOR_KEYS:
            if not value.strip():
                return value
            self._count("investigator")
            self.masked_fields += 1
            if self.mode == "strict":
                return REMOVED
            return _mask_name(value) if " " in value.strip() \
                else _mask_first(value)
        if k == "reference":  # typed by the investigator, may name a target
            new = self._scrub_persons(self._scrub_phones(
                self._scrub_targets(self._decode_names(value))))
            if new != value:
                self.masked_fields += 1
            return new
        if k in _PRESERVE_KEYS or _is_hash_key(k) \
                or _is_timestamp_key(k):
            return value
        if k in _URL_KEYS:
            new = self.redact_url(value)
        elif k in _FILENAME_KEYS:
            new = self.redact_filename(value)
        elif k in _NAME_KEYS:
            new = self.redact_typed(value, "name")
        elif k in _ADDRESS_KEYS:
            new = self.redact_typed(value, "address")
        elif k in _LOCATION_KEYS:
            new = REMOVED if self.mode == "strict" and value.strip() \
                else self.redact_text(value)
            if new == REMOVED:
                self._count("location")
        elif k in _SERIAL_KEYS:
            new = self.redact_typed(value, "serial")
        elif k in ("source_entity", "target_entity", "entity_ref"):
            new = self._redact_entity_ref(value)
        elif _key_category(k):
            new = self.redact_typed(value, _key_category(k))
        else:
            new = self.redact_text(value)
        if new != value:
            self.masked_fields += 1
        return new

    def _redact_entity_ref(self, value: str) -> str:
        if ":" in value:
            typ, _, rest = value.partition(":")
            category = _TYPE_CATEGORY.get(typ.strip().lower())
            if category and rest.strip():
                return f"{typ.strip()}: {self.redact_typed(rest.strip(), category)}"
        return self.redact_text(value)

    # Walks one object. Its "type"/"label" decides how the sibling values are
    # masked.
    def _redact_dict(self, value: dict) -> dict:
        typ = str(value.get("type") or "").lower()
        category = _TYPE_CATEGORY.get(typ)
        label_category = _label_category(value.get("label", "")) \
            if "label" in value and "value" in value else None
        out = {}
        for key, item in value.items():
            k = str(key).lower()
            if _is_secret_key(k):
                if item:
                    self._count("secret")
                    self.masked_fields += 1
                out[key] = "" if isinstance(item, str) else None
                continue
            if self.mode != "standard" and k in _COORD_KEYS \
                    and isinstance(item, (int, float)):
                places = 2 if self.mode == "partial" else 1
                new = round(float(item), places)
                if new != item:
                    self._count("coordinates")
                    self.masked_fields += 1
                out[key] = new
                continue
            # A numeric record id long enough to read as a phone number
            # (crt.sh certificate id) is masked like the same number in the
            # text and link beside it.
            if self.mode != "standard" and k == "id" and type(item) is int \
                    and _LONG_DIGITS_RE.fullmatch(str(item)):
                out[key] = self.redact_text(str(item))
                if out[key] == str(item):
                    out[key] = item
                else:
                    self.masked_fields += 1
                continue
            if self.mode != "standard" and isinstance(item, str) \
                    and key in ("target", "value") and category:
                new = self.redact_typed(item, category)
                if new != item:
                    self.masked_fields += 1
                out[key] = new
                continue
            if self.mode != "standard" and isinstance(item, str) \
                    and key == "value" and label_category:
                new = self.redact_typed(item, label_category)
                if new != item:
                    self.masked_fields += 1
                out[key] = new
                continue
            if self.mode != "standard" and isinstance(item, str) \
                    and key == "title" and typ:
                # e.g. map point titled with its target value
                new = self.redact_text(item)
                if new != item:
                    self.masked_fields += 1
                out[key] = new
                continue
            if isinstance(item, (dict, list, tuple)):
                out[key] = self.redact_structure(item, str(key))
            elif isinstance(item, str):
                out[key] = self._redact_leaf(item, str(key))
            else:
                out[key] = item
        return out

    # ------------------------------------------------------------ validation
    def find_residuals(self, value, _key: str = "") -> list[str]:
        """Categories of full identifiers still present (partial/strict)."""
        if self.mode == "standard":
            return []
        findings: list[str] = []
        if isinstance(value, dict):
            for key, item in value.items():
                k = str(key).lower()
                if _is_secret_key(k) and item:
                    findings.append("secret")
                if k in _INVESTIGATOR_KEYS and isinstance(item, str) \
                        and item.strip():
                    ok = item == REMOVED if self.mode == "strict" \
                        else "***" in item
                    if not ok:
                        findings.append("investigator")
                if k in _COORD_KEYS and isinstance(item, (int, float)):
                    places = 2 if self.mode == "partial" else 1
                    if round(float(item), places) != float(item):
                        findings.append("coordinates")
                if k in ("source_entity", "target_entity", "entity_ref") \
                        and isinstance(item, str):
                    prefix, separator, rest = item.partition(":")
                    if separator and prefix.strip().lower() in _TYPE_CATEGORY:
                        item = rest
                findings += self.find_residuals(item, str(key))
        elif isinstance(value, (list, tuple)):
            for item in value:
                findings += self.find_residuals(item, _key)
        elif isinstance(value, str):
            k = _key.lower()
            if k in _PRESERVE_KEYS or _is_hash_key(k) \
                    or _is_timestamp_key(k):
                return findings
            findings += self._residuals_in_text(value)
        return findings

    # Safety net: looks for identifiers that survived masking. Hashes, UUIDs
    # and timestamps are set aside to avoid false positives.
    def _residuals_in_text(self, text: str) -> list[str]:
        decoded = self._decode_names(text)
        findings = [kind for value, kind in self.known_targets.items()
                    if self._target_pattern(value, kind).search(text)
                    or (decoded != text and self._target_pattern(value, kind).search(decoded))]
        if any(pattern.search(decoded) for pattern in (_LEI, _REGISTER)):
            findings.append("registry")
        if decoded != text and self.persons.found_in(decoded):
            findings.append("name")
        protected: list[str] = []

        def protect(match):
            protected.append(match.group(0))
            return "\ue000x\ue001"

        scan = _WAYBACK_RE.sub(lambda m: m.group(1) + "\ue000x\ue001"
                               + m.group(3), text)
        scan = _SHA_RE.sub(protect, scan)
        scan = _UUID_RE.sub(protect, scan)
        scan = _DATE_RE.sub(protect, scan)
        scan = _HTTP_DATE_RE.sub(protect, scan)
        # Masked placeholders/forms are expected, not residuals.
        # A removed target must not let its neighbours join up («Saw [company
        # removed] at www.x.gr» is not the e-mail «Saw at www.x.gr»).
        scan = re.sub(r"\[(?:company|domain|hash) removed\]", "\ue000", scan)
        scan = re.sub(r"\[[a-z]+ removed\]|\[removed\]|\[file removed\]",
                      " ", scan)
        scan = re.sub(r"[A-Za-z0-9]\*\*\*@[A-Za-z0-9.\-]+", " ", scan)
        # Preserve the same boundary for Partial masks such as "Saw N*** at www.x.gr".
        scan = re.sub(r"@?[A-Za-z0-9]\*\*\*", "\ue000", scan)
        scan = re.sub(r"[A-Z]{2}\d{2} \*\*\*\* \*\*\*\* \*\*\*\* \d{4}",
                      " ", scan)
        checks = (
            ("email", _EMAIL_ENCODED_RE), ("email", _EMAIL_OBFUSCATED_RE),
            ("onion", _ONION_RE), ("wallet", _ETH_RE), ("wallet", _BTC_RE),
            ("vin", _VIN_RE), ("taxid", _TAX_RE),
            ("plate", _PLATE_CANON_RE), ("plate", _PLATE_RE),
            ("phone", _WAME_RE), ("phone", _PHONE_INTL_RE),
            ("phone", _PHONE_GR_RE), ("phone", _LONG_DIGITS_RE),
            ("handle", _HANDLE_RE), ("mac", _MAC_RE),
        )
        for category, pattern in checks:
            if pattern.search(scan):
                findings.append(category)
        if any(_is_chain_address(m.group(0))
               for m in _CHAIN_CANDIDATE_RE.finditer(scan)):
            findings.append("wallet")
        if any(_phone_regex(d).search(scan) for d in self.known_phones):
            findings.append("phone")
        if any(_iban_candidate(m.group(1)) for m in _IBAN_RE.finditer(scan)):
            findings.append("iban")
        if any(all(int(g) <= 255 for g in m.groups())
               for m in _IPV4_RE.finditer(scan)):
            findings.append("ip")
        if any(_split_ipv6(m.group(0))
               for m in _IPV6_CANDIDATE_RE.finditer(scan)):
            findings.append("ip")
        if _COORD_PAIR_RE.search(scan):
            findings.append("coordinates")
        without_parameters = _URL_PARAMETER_RE.sub("\ue000", scan)
        for user in self.known_usernames:
            if len(user) >= 2 and \
                    self._username_pattern_for(user).search(without_parameters):
                findings.append("username")
        for name in self.known_names:
            if name.lower() in scan.lower():
                findings.append("investigator")
        if self.persons.found_in(scan):
            findings.append("name")
        if "://" in scan:
            for url in _URL_RE.findall(scan):
                try:
                    parts = urlsplit(url)
                except ValueError:
                    continue
                if parts.username or parts.password:
                    findings.append("url-userinfo")
                if self.mode == "strict" and parts.path not in (
                        "", "/", "/[removed]") and \
                        "web.archive.org" not in (parts.hostname or ""):
                    findings.append("url-path")
        return findings

    # Raises instead of letting an export with unmasked data leave.
    def validate(self, value) -> None:
        findings = self.find_residuals(value)
        if findings:
            raise RedactionValidationError(findings, self.mode)


def redact_value(value, mode: str, known_usernames=(), known_names=()):
    """Redact + validate a structure; returns (copy, summary)."""
    redactor = Redactor(mode, known_usernames, known_names)
    redactor.collect_context(value)
    out = redactor.redact_structure(copy.deepcopy(value))
    redactor.validate(out)
    return out, redactor.summary()


def mask_text(text: str, mode: str = "partial", known_usernames=(),
              known_names=()) -> str:
    redactor = Redactor(mode, known_usernames, known_names)
    out = redactor.redact_text(text)
    redactor.validate(out)
    return out
