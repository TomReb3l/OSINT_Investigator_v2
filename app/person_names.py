"""Recognise a known person's name in every form an export may carry it.

A person investigation repeats its target in many shapes: words in another
order («Putin Vladimir»), derived usernames («vladimir.p», «vputin»), Greek
and Latin spellings, sanctions-list variants. Matching only the typed string
let parts of the name survive protected exports, so the unit of matching here
is one "run" (a word, or words joined by ``.``, ``_`` or ``-``): a run that
belongs to a known name is masked as a whole.

Over-masking is accepted: in the export of a person investigation a word that
equals part of the name is hidden even when it means something else.
"""
from __future__ import annotations

import re
import unicodedata

from .entity_resolution import name_key
from .social import transliterate_variants

# A word, or words joined as usernames and host names join them.
_RUN_RE = re.compile(r"[^\W_]+(?:[._\-][^\W_]+)*")
_JOINER_RE = re.compile(r"[._\-]")
# Name particles are too common to identify anyone on their own.
_PARTICLES = frozenset(
    "de da di del el al la le van von der bin of του της των".split())
# A part this long is also recognised inside a longer run («putinfan»).
_INSIDE_MIN = 5
# What username candidates add around a name (see social.username_variants).
_AFFIXES_RE = re.compile(r"^the|(?:official|gr)$")


def _fold(text: str) -> str:
    """Case- and accent-insensitive form of ``text``."""
    decomposed = unicodedata.normalize("NFD", text.casefold())
    return "".join(c for c in decomposed if not unicodedata.combining(c))


def _composed_of(text: str, words: set, initials: set) -> bool:
    """True when ``text`` is name parts and initials written together, with
    at least one full part (so initials alone never match)."""
    # reachable[i] = set of "has a full part" flags for the prefix text[:i]
    reachable: list[set] = [set() for _ in range(len(text) + 1)]
    reachable[0].add(False)
    for start in range(len(text)):
        for has_word in reachable[start]:
            if text[start] in initials:
                reachable[start + 1].add(has_word)
            for word in words:
                if text.startswith(word, start):
                    reachable[start + len(word)].add(True)
    return True in reachable[-1]


class PersonNames:
    """The names of the persons under investigation in one export."""

    def __init__(self):
        self.words: set[str] = set()  # match a whole part of a run
        self.inside: set[str] = set()  # also match inside a run
        self.initials: set[str] = set()

    def __bool__(self) -> bool:
        return bool(self.words)

    def add(self, target: str) -> None:
        """Learn a person target («Name Surname | City | Profession»)."""
        name = str(target or "").split("|")[0]
        # Include the phonetic form used by similar-name correlations.
        self.words.update(w for w in name_key(name).split()
                          if len(w) >= 2 and w not in _PARTICLES)
        for part in re.findall(r"[^\W\d_]+", name):
            folded = _fold(part)
            if len(folded) < 2 or folded in _PARTICLES:
                continue
            # Greek names are also written in Latin letters (usernames,
            # search queries, sanctions lists).
            spellings = {folded, *map(_fold, transliterate_variants(part, 12))}
            self.words |= {s for s in spellings if len(s) >= 2}
            self.initials |= {s[0] for s in spellings if s}
            self.inside |= {s for s in spellings if len(s) >= _INSIDE_MIN}
            # «Παπαδόπουλος» → «Παπαδόπουλου»: match the stem as well.
            stem = folded.removesuffix("σ")
            if stem != folded and len(stem) >= _INSIDE_MIN:
                self.inside.add(stem)

    def matches(self, run: str) -> bool:
        """Does this run spell the name, or a part or username of it?"""
        pieces = [re.sub(r"\d+", "", p) for p in _JOINER_RE.split(_fold(run))]
        if any(piece in self.words for piece in pieces):
            return True
        squashed = "".join(pieces)
        if any(part in squashed for part in self.inside):
            return True
        core = _AFFIXES_RE.sub("", squashed)
        return _composed_of(core, self.words, self.initials)

    def replace(self, text: str, mask) -> tuple[str, int]:
        """``(text with every matching run passed to mask, hits)``."""
        if not self:
            return text, 0
        hits = 0

        def one(match):
            nonlocal hits
            if not self.matches(match.group(0)):
                return match.group(0)
            hits += 1
            return mask(match.group(0))

        return _RUN_RE.sub(one, text), hits

    def cut_by(self, text: str, start: int, end: int) -> bool:
        """Would masking ``text[start:end]`` split a word of the name?

        True when the span stops inside a word and every word it touches
        belongs to the name, so the whole words can be masked instead. The
        username «putin.vladimir» matches «Putin Vladimir|ovich» like that.
        """
        first, last = start, end
        while first > 0 and text[first - 1].isalnum():
            first -= 1
        while last < len(text) and text[last].isalnum():
            last += 1
        return (first, last) != (start, end) and all(
            self.matches(run) for run in _RUN_RE.findall(text[first:last]))

    def found_in(self, text: str) -> bool:
        return bool(self) and any(
            self.matches(run) for run in _RUN_RE.findall(text))
