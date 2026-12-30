"""Depth-3 pivot engine: ranking, budget and provenance of pivots.

Nothing here performs a lookup itself. The caller supplies the function that
investigates one pivot, so budgets and stop conditions can be tested without
network access.
"""
from __future__ import annotations

import asyncio
import time
from typing import Awaitable, Callable

from . import db

MAX_DEPTH = 3
MAX_RUNS = 30
MIN_SECONDS, MAX_SECONDS = 30, 600
SECTION_TITLE = "Προέλευση (αλυσίδα pivot)"

# Expected gain: identifiers that unlock identity or infrastructure first.
GAIN = {"email": 95, "phone": 92, "username": 90, "wallet": 88, "iban": 86,
        "domain": 84, "person": 82, "taxid": 80, "plate": 78, "url": 76,
        "ip": 72, "company": 70, "vin": 68, "hash": 64}
# Relative cost: how many external requests one lookup of this type makes.
COST = {"username": 3, "domain": 3, "url": 2, "email": 2, "company": 2,
        "person": 2}
_KNOWN_PENALTY = 30


def rank(pivots: list[dict], seen: Callable[[dict], int]) -> list[dict]:
    """Pivots ordered by expected gain per cost, each with the reason why."""
    ranked = []
    for pivot in pivots:
        gain, cost = GAIN.get(pivot["type"], 50), COST.get(pivot["type"], 1)
        known = seen(pivot)
        score = round(gain / (1 + 0.2 * (cost - 1))) - (_KNOWN_PENALTY if known else 0)
        why = f"αναμενόμενο κέρδος {gain}, κόστος {cost}"
        if known:
            why += f", ήδη σε {known} προηγούμενες έρευνες"
        ranked.append({**pivot, "score": score, "why": why})
    return sorted(ranked, key=lambda p: (-p["score"], p["id"]))


async def run(first_level: list[dict], *,
              investigate: Callable[[dict], Awaitable[dict]],
              order: Callable[[list[dict]], list[dict]],
              cancelled: Callable[[], Awaitable[bool]],
              max_depth: int, max_runs: int, max_seconds: float,
              clock: Callable[[], float] = time.monotonic) -> dict:
    """Investigate pivots level by level until done or a limit is reached.

    ``investigate`` must either store its result completely or raise; it
    returns a report dict and may list newly created pivots under "new".
    """
    started, results, stop = clock(), [], "done"
    level, depth = order(first_level), 1
    while level and stop == "done":
        following: list[dict] = []
        for pivot in level:
            remaining = max_seconds - (clock() - started)
            if await cancelled():
                stop = "cancelled"
            elif len(results) >= max_runs:
                stop = "max_runs"
            elif remaining <= 0:
                stop = "max_seconds"
            if stop != "done":
                break
            try:
                # A URL capture writes files as it goes, so it is not cut off.
                report = await asyncio.wait_for(
                    investigate(pivot),
                    None if pivot["type"] == "url" else remaining)
                following += report.pop("new", [])
                results.append({"pivot_id": pivot["id"], "depth": depth,
                                "ok": True, **report})
            except asyncio.TimeoutError:
                stop = "max_seconds"
                break
            except Exception as exc:
                results.append({"pivot_id": pivot["id"], "depth": depth,
                                "ok": False, "error": str(exc)})
        if depth >= max_depth:
            if following and stop == "done":
                stop = "max_depth"
            break
        level, depth = order(following), depth + 1
    return {"results": results, "stop_reason": stop,
            "seconds": round(clock() - started, 1)}


def chain(pivot: dict) -> list[dict]:
    """The steps that led to ``pivot``, oldest first."""
    steps, seen = [], set()
    with db.connect() as conn:
        while pivot and pivot["id"] not in seen:
            seen.add(pivot["id"])
            source_id = pivot.get("source_investigation_id")
            parent = conn.execute(
                "SELECT type, target, confidence FROM investigations WHERE id=?",
                (source_id,)).fetchone() if source_id else None
            steps.append({
                "type": pivot["type"], "value": pivot["value"],
                "from": (f"{parent['type']} {parent['target']}" if parent
                         else pivot.get("source_entity") or "—"),
                "source": pivot.get("source") or "",
                "found_at": pivot.get("created_at") or "",
                "confidence": parent["confidence"] if parent else "ανεπιβεβαίωτο",
            })
            row = conn.execute(
                "SELECT * FROM pivots WHERE investigated_investigation_id=?",
                (source_id,)).fetchone() if source_id else None
            pivot = dict(row) if row else None
    return steps[::-1]


def provenance_section(steps: list[dict]) -> dict:
    """Report section for the chain, so every view and export carries it."""
    items = []
    for number, step in enumerate(steps, 1):
        parts = [f"{step['type']} {step['value']} ← {step['from']}"]
        if step["source"]:
            parts.append(f"πηγή: {step['source']}")
        parts += [step["found_at"], step["confidence"]]
        items.append({"label": f"Βήμα {number}", "value": " · ".join(filter(None, parts)),
                      "compact": True})
    return {"title": SECTION_TITLE, "kind": "provenance", "items": items,
            "links": []}
