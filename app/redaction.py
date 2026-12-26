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
.onion, tax id, precise coordinates).  Investigator usernames/names and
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

PROTECTION_MODES = ("standard", "partial", "strict")

REMOVED = "[removed]"


class InvalidProtectionError(ValueError):
    """Unknown protection mode (endpoint: HTTP 400)."""


class RedactionValidationError(RuntimeError):
    """A full identifier survived redaction; export must be blocked.

    ``findings`` holds category names only, never values."""

    def __init__(self, findings):
        self.findings = sorted(set(findings))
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
    "app_version", "protection", "reference", "priority", "http_status",
    "status_code", "count", "total", "passed", "degree", "betweenness",
    "degree_centrality", "bridge", "approximate", "manual", "pinned",
    "done", "changed", "is_demo", "demo", "redacted", "masked_fields",
    "screenshots_excluded", "validation", "investigation_id", "case_id",
    "entity_id", "ref_id", "investigation_ids", "relation", "action",
    "profile", "profile_name", "reason", "source", "sources",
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
    "person": "name", "name": "name", "domain": "domain",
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
    (("τηλέφωνο", "phone", "mobile", "κιν", "αριθμός κλήσης"), "phone"),
    (("πινακίδα", "plate"), "plate"),
    (("vin", "αριθμός πλαισίου"), "vin"),
    (("ip", "διεύθυνση ip"), "ip"),
    (("username", "όνομα χρήστη", "handle", "προφίλ"), "username"),
    (("αφμ", "vat", "tax"), "taxid"),
    (("wallet", "πορτοφόλι"), "wallet"),
    (("onion",), "onion"),
    (("ονοματεπώνυμο", "full name", "όνομα κατόχου"), "name"),
    (("αρχείο", "filename", "file name"), "filename"),
    (("διεύθυνση κατοικίας", "address"), "address"),
)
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
        if any(h == text or h in text for h in hints):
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
_URL_RE = re.compile(r"https?://[^\s<>\"'\)\]]+", re.IGNORECASE)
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
_ETH_RE = re.compile(r"\b0x[0-9a-fA-F]{40}\b")
_BTC_RE = re.compile(
    r"\b(?:bc1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{11,71}|"
    r"[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b", re.IGNORECASE)
_VIN_RE = re.compile(r"\b[A-HJ-NPR-Z0-9]{17}\b")
_IPV4_RE = re.compile(r"(?<![\d.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})"
                      r"(?![\d.])")
_IPV6_CANDIDATE_RE = re.compile(
    r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}"
    r"(?![0-9A-Fa-f:])")


def _is_ipv6(value: str) -> bool:
    import ipaddress
    try:
        return isinstance(ipaddress.ip_address(value),
                          ipaddress.IPv6Address)
    except ValueError:
        return False
_PLATE_CANON_RE = re.compile(r"\b[A-Za-z]{2}:([A-Za-z0-9]{4,10})\b")
_PLATE_RE = re.compile(
    r"(?<![A-Za-zΑ-Ωα-ω0-9])([A-Za-zΑ-Ωα-ω]{3})[\s\-]?(\d{4})"
    r"(?![0-9])")
_TAX_RE = re.compile(
    r"\b(?:EL|GR)\d{9}\b|\b(?:DE|FR|IT|ES|NL|BE|AT|CY|BG|RO|PL|GB)"
    r"\d{8,12}\b")
_PHONE_INTL_RE = re.compile(
    r"(?:%2B|\+|00)(\d{1,3})[\s\-.]?(\d[\d\s\-.]{6,14}\d)(?!\d)")
_PHONE_GR_RE = re.compile(
    r"(?<!\d)(?:69\d|2\d{2})[\s\-.]?\d{3}[\s\-.]?\d{4}(?!\d)")
_WAME_RE = re.compile(r"(wa\.me/|api\.whatsapp\.com/send\?phone=)(\d{10,15})",
                      re.IGNORECASE)
_LONG_DIGITS_RE = re.compile(r"(?<![0-9A-Fa-f])\d{10,15}(?![0-9A-Fa-f])")
_HANDLE_RE = re.compile(r"(?<![A-Za-z0-9._%+\-*])@([A-Za-z0-9._]{2,64})\b")
_COORD_PAIR_RE = re.compile(
    r"(?<![\d.])(-?\d{1,2}\.\d{3,})\s*,\s*(-?\d{1,3}\.\d{3,})(?![\d.])")
_MAC_RE = re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b")


def _iban_compact(value: str) -> str:
    return re.sub(r"[\s\-]|%20", "", value, flags=re.IGNORECASE).upper()


def _iban_valid(compact: str) -> bool:
    if not (15 <= len(compact) <= 34) or not re.fullmatch(
            r"[A-Z]{2}\d{2}[A-Z0-9]+", compact):
        return False
    rearranged = compact[4:] + compact[:4]
    digits = "".join(str(int(c, 36)) if c.isalpha() else c
                     for c in rearranged)
    return int(digits) % 97 == 1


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
        self.categories: Counter = Counter()
        self.masked_fields = 0
        self.known_usernames = {str(u).strip() for u in known_usernames
                                if str(u).strip()}
        self.known_names = {str(n).strip() for n in known_names
                            if str(n).strip()}

    # ------------------------------------------------------------ context
    def collect_context(self, value) -> None:
        """Learn investigator usernames/names + username targets so they
        are scrubbed wherever they reappear in the export."""
        if isinstance(value, dict):
            typ = str(value.get("type") or "").lower()
            for key, item in value.items():
                if isinstance(item, str) and item.strip():
                    if key in _INVESTIGATOR_KEYS:
                        if " " in item.strip():
                            self.known_names.add(item.strip())
                        else:
                            self.known_usernames.add(item.strip())
                    if typ == "username" and key in ("target", "value"):
                        self.known_usernames.add(item.strip().lstrip("@"))
                    if typ == "person" and key in ("target", "value"):
                        self.known_names.add(item.strip())
                self.collect_context(item)
        elif isinstance(value, (list, tuple)):
            for item in value:
                self.collect_context(item)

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
        if self.mode == "standard" or category == "hash":
            return value
        text = value.strip()
        if category == "url":
            return self.redact_url(text)
        if category == "filename":
            return self.redact_filename(text)
        if self.mode == "strict":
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

    def redact_filename(self, name: str) -> str:
        if self.mode == "standard" or not name:
            return name
        base = name.replace("\\", "/").rsplit("/", 1)[-1]
        stem, dot, ext = base.rpartition(".")
        if not dot or len(ext) > 10 or " " in ext:
            stem, ext = base, ""
        if self.mode == "strict":
            self._count("filename")
            return "[file removed]" + ("." + ext if ext else "")
        masked = self.redact_text(stem).replace(" ", "-")
        if masked != stem:
            self._count("filename")
        return masked + ("." + ext if ext else "")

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
        except ValueError:
            return self.redact_text(text)
        if not parts.netloc:
            return self.redact_text(text)
        host = parts.hostname or ""
        # A bare IP / onion host is itself an identifier.
        host_out = host
        if _IPV4_RE.fullmatch(host) or host.endswith(".onion"):
            host_out = self.redact_text(host)
            if self.mode == "strict":
                host_out = "[removed]"
        if parts.port:
            host_out = f"{host_out}:{parts.port}"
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
                segments.append(quote(self.redact_text(decoded).replace(" *** **", "***"),
                                      safe=":@-._~!$&'()*+,;="))
            else:
                segments.append(seg)
        query = ""
        if parts.query:
            pairs = []
            for pair in parts.query.split("&"):
                k, eq, v = pair.partition("=")
                if eq and k.lower() in _SENSITIVE_QUERY_KEYS:
                    pairs.append(k + "=" + quote(
                        self.redact_text(unquote(v)).replace(
                            " *** **", "***"), safe="*@"))
                elif eq:
                    pairs.append(k + "=" + quote(
                        self.redact_text(unquote(v)).replace(
                            " *** **", "***"), safe="*:@-._~"))
                else:
                    pairs.append(pair)
            query = "&".join(pairs)
        # userinfo (user:pass@) never survives partial/strict.
        return urlunsplit((parts.scheme, host_out, "/".join(segments),
                           query, ""))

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

        def _protect_wayback(m):
            protected.append(m.group(2))
            return (m.group(1) + f"\ue000{len(protected) - 1}\ue001"
                    + m.group(3))

        out = _WAYBACK_RE.sub(_protect_wayback, out)
        out = _SHA_RE.sub(protect, out)
        out = _UUID_RE.sub(protect, out)
        out = _DATE_RE.sub(protect, out)
        # Known investigator/target usernames + names, any separator.
        for name in sorted(self.known_names, key=len, reverse=True):
            out = sub(re.compile(re.escape(name), re.IGNORECASE),
                      lambda m: REMOVED if strict else _mask_name(m.group(0)),
                      "investigator", out)
        for user in sorted(self.known_usernames, key=len, reverse=True):
            if len(user) < 2:
                continue
            out = sub(
                re.compile(r"(?<![A-Za-z0-9])" + _username_pattern(user) +
                           r"(?![A-Za-z0-9])", re.IGNORECASE),
                lambda m: REMOVED if strict else _mask_first(m.group(0)),
                "username", out)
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
        out = sub(_ETH_RE, lambda m: "[wallet removed]" if strict else
                  m.group(0)[:6] + "…" + m.group(0)[-4:], "wallet", out)
        out = sub(_BTC_RE, lambda m: "[wallet removed]" if strict else
                  m.group(0)[:6] + "…" + m.group(0)[-4:], "wallet", out)
        out = sub(_MAC_RE, lambda m: "[mac removed]" if strict else
                  m.group(0)[:8] + ":**:**:**", "mac", out)
        out = sub(_IPV6_CANDIDATE_RE,
                  lambda m: ("[ip removed]" if strict else
                             m.group(0).split(":")[0] + ":****")
                  if _is_ipv6(m.group(0)) else m.group(0), "ip", out)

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
        for i, original in enumerate(protected):
            out = out.replace(f"\ue000{i}\ue001", original)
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

    def _residuals_in_text(self, text: str) -> list[str]:
        findings = []
        protected: list[str] = []

        def protect(match):
            protected.append(match.group(0))
            return "\ue000x\ue001"

        scan = _WAYBACK_RE.sub(lambda m: m.group(1) + "\ue000x\ue001"
                               + m.group(3), text)
        scan = _SHA_RE.sub(protect, scan)
        scan = _UUID_RE.sub(protect, scan)
        scan = _DATE_RE.sub(protect, scan)
        # Masked placeholders/forms are expected, not residuals.
        scan = re.sub(r"\[[a-z]+ removed\]|\[removed\]|\[file removed\]",
                      " ", scan)
        scan = re.sub(r"[A-Za-z0-9]\*\*\*@[A-Za-z0-9.\-]+", " ", scan)
        scan = re.sub(r"@?[A-Za-z0-9]\*\*\*", " ", scan)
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
        if any(_iban_candidate(m.group(1)) for m in _IBAN_RE.finditer(scan)):
            findings.append("iban")
        if any(all(int(g) <= 255 for g in m.groups())
               for m in _IPV4_RE.finditer(scan)):
            findings.append("ip")
        if any(_is_ipv6(m.group(0))
               for m in _IPV6_CANDIDATE_RE.finditer(scan)):
            findings.append("ip")
        if _COORD_PAIR_RE.search(scan):
            findings.append("coordinates")
        for user in self.known_usernames:
            if len(user) >= 2 and re.search(
                    r"(?<![A-Za-z0-9])" + _username_pattern(user) +
                    r"(?![A-Za-z0-9])", scan, re.IGNORECASE):
                findings.append("username")
        for name in self.known_names:
            if name.lower() in scan.lower():
                findings.append("investigator")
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

    def validate(self, value) -> None:
        findings = self.find_residuals(value)
        if findings:
            raise RedactionValidationError(findings)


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
