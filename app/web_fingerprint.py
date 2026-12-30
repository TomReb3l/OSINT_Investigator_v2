"""What a page's own HTML says about how it was built.

These are indications, not proof: a marker shows that the page loads or
declares something, not that the site runs on it today.
"""
from __future__ import annotations

import re

# Platform -> a fragment of the addresses its pages load from.
_ASSET_MARKERS = (
    ("WordPress", "/wp-content/"), ("WordPress", "/wp-includes/"),
    ("Drupal", "/sites/default/files/"),
    ("Shopify", "cdn.shopify.com/"), ("Wix", "static.wixstatic.com/"),
    ("Squarespace", "static1.squarespace.com/"),
    ("Next.js", "/_next/static/"), ("Nuxt", "/_nuxt/"),
)
# Only addresses the page itself links to, never words in its text.
_ASSET_RE = re.compile(
    r"<(?:script|link|img)\b[^>]*?\b(?:src|href)\s*=\s*[\"']([^\"']{1,500})",
    re.IGNORECASE)
_META_RE = re.compile(r"<meta\b[^>]{0,500}>", re.IGNORECASE)
_ATTR_RE = re.compile(r"\b(name|content)\s*=\s*[\"']([^\"']{0,200})[\"']",
                      re.IGNORECASE)
# Measurement and tag manager ids: the same id on two sites is a lead worth
# checking, since one account usually manages both.
_TRACKER_RE = re.compile(
    r"(?<![A-Za-z0-9-])(G-(?=[A-Z0-9]*\d)[A-Z0-9]{8,12}|GTM-[A-Z0-9]{5,8}|"
    r"UA-\d{5,10}-\d{1,3})(?![A-Za-z0-9-])")
MAX_IDS = 8


def _generators(html_text: str) -> list[str]:
    found = []
    for tag in _META_RE.findall(html_text):
        attrs = {key.lower(): value for key, value in _ATTR_RE.findall(tag)}
        if attrs.get("name", "").lower() == "generator" and \
                attrs.get("content", "").strip():
            found.append(f"generator: {attrs['content'].strip()[:80]}")
    return found


def technology_hints(html_text: str) -> list[str]:
    """Declared generators and platforms whose files the page loads."""
    assets = " ".join(_ASSET_RE.findall(html_text or ""))
    hints = _generators(html_text or "")
    hints += [name for name, marker in _ASSET_MARKERS if marker in assets]
    return list(dict.fromkeys(hints))


def tracker_ids(html_text: str) -> list[str]:
    """Analytics and tag manager ids that appear in the page."""
    return list(dict.fromkeys(_TRACKER_RE.findall(html_text or "")))[:MAX_IDS]
