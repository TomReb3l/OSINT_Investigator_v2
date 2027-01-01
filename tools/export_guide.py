"""Write the in-app user guide to docs/ as Markdown, one file per language.

``app/guide.py`` is the single source of the manual; the files in ``docs/``
are generated so that it can also be read on GitHub. Run after editing it:

    python tools/export_guide.py
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app import guide  # noqa: E402  (needs the repository root on the path)

FILES = {"el": ROOT / "docs" / "USER_GUIDE_EL.md",
         "en": ROOT / "docs" / "USER_GUIDE_EN.md"}
HEADINGS = {"el": ("Οδηγός χρήσης", "Έκδοση {version} · {date}"),
            "en": ("User guide", "Version {version} · {date}")}
CALLOUTS = {"warn": "⚠️", "tip": "💡"}


def _cell(text: str) -> str:
    return text.replace("|", "\\|")


def _table(rows: list) -> str:
    lines = ["| " + " | ".join(_cell(c) for c in row) + " |" for row in rows]
    lines.insert(1, "|" + " --- |" * len(rows[0]))
    return "\n".join(lines)


def _block(kind: str, content) -> str:
    if kind == "ul":
        return "\n".join(f"- {item}" for item in content)
    if kind == "steps":
        return "\n".join(f"{n}. {item}" for n, item in enumerate(content, 1))
    if kind == "table":
        return _table(content)
    if kind == "links":
        return "\n".join(f"- [{link['label']}]({link['url']})"
                         for link in content)
    if kind in CALLOUTS:
        return f"> {CALLOUTS[kind]} {content}"
    if kind == "p":
        return content
    raise ValueError(f"Unknown guide block type: {kind}")


def render(lang: str) -> str:
    """Return the whole manual in ``lang`` ("el" or "en") as Markdown."""
    view = guide.guide_view(lang)
    title, subtitle = HEADINGS[lang]
    parts = [f"# OSINT Investigator — {title}",
             "<!-- Generated from app/guide.py by tools/export_guide.py. -->",
             subtitle.format(**view)]
    for section in view["sections"]:
        parts.append(f"## {section['title']}")
        parts += [_block(b["type"], b["content"]) for b in section["blocks"]]
    return "\n\n".join(parts) + "\n"


def main() -> None:
    for lang, path in FILES.items():
        path.write_text(render(lang), encoding="utf-8", newline="\n")
        print(f"wrote {path.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
