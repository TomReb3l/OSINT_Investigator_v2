"""Depth-3 entity resolution: similar names and timeline contradictions.

Both produce leads with evidence, always "probable": nothing is merged and
nobody is identified.
"""
from __future__ import annotations

import re

from .social import transliterate_variants

# Spellings that transliterated (Greek) names commonly alternate between.
_PHONETIC = (("ph", "f"), ("ch", "h"), ("kh", "h"), ("ou", "u"), ("ei", "i"),
             ("oi", "i"), ("ai", "e"), ("mp", "b"), ("nt", "d"), ("gk", "g"),
             ("y", "i"), ("w", "o"))


def _token_key(word: str) -> str:
    key = next(iter(transliterate_variants(word, limit=1)), "")
    for spelling, sound in _PHONETIC:
        key = key.replace(spelling, sound)
    return re.sub(r"(.)\1+", r"\1", key)


def name_key(name: str) -> str:
    """Spelling-independent key of a full name, ignoring word order.

    Empty for single words: a lone first name matches far too many people.
    """
    words = [w for w in re.split(r"[\s.,\-]+", name or "") if len(w) > 1]
    keys = sorted(filter(None, map(_token_key, words)))
    return " ".join(keys) if len(keys) > 1 else ""


_DATE = r"(\d{4}-\d{2}-\d{2})"
# (label prefix, pattern of the earliest date, source name)
_HISTORY = (("Wayback — καταγραφές", rf"πρώτη: {_DATE}", "Wayback Machine"),
            ("Ισχύς πιστοποιητικών", rf"έναρξη από: {_DATE}", "crt.sh"))


def timeline_conflicts(sections: list[dict]) -> list[dict]:
    """Records dated before the domain's current registration date."""
    items = [i for s in sections for i in s.get("items") or []]
    registered = next(
        (m.group(1) for i in items if i.get("label") == "Καταχώρηση"
         for m in [re.match(_DATE, str(i.get("value")))] if m), None)
    if not registered:
        return []
    conflicts = []
    for prefix, pattern, source in _HISTORY:
        for item in items:
            found = re.search(pattern, str(item.get("value")))
            if (str(item.get("label", "")).startswith(prefix) and found
                    and found.group(1) < registered):
                conflicts.append({
                    "label": "Αντίφαση χρονολογίου",
                    "value": (f"{source}: {found.group(1)} · πριν την καταχώρηση "
                              f"{registered} · πιθανή επανακαταχώρηση ή "
                              "προηγούμενος κάτοχος"),
                    "status": "possible"})
    return conflicts
