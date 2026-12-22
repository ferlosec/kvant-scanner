"""Standards mappings and the deadline view.

Requirements live in data/standards/*.yaml. Each requirement lists the
conditions under which a finding falls under it; a finding can map to many
requirements across standards. Nothing about any standard is in this code.
"""

from __future__ import annotations

import functools
import re
from datetime import date
from typing import Any

from kvant import datastore
from kvant.findings import is_setting
from kvant.model import COUNTED, Asset, Finding, ScanResult


@functools.cache
def catalogue() -> tuple[dict[str, dict], list[dict]]:
    stds: dict[str, dict] = {}
    reqs: list[dict] = []
    for name in datastore.list_files("standards"):
        doc = datastore.load(name)
        for sid, s in (doc.get("standards") or {}).items():
            stds[sid] = {"id": sid, **s, "file": name}
        for r in doc.get("requirements") or []:
            r = dict(r)
            r["_any"] = r.get("components_any") or None
            r["_none"] = r.get("components_none") or None
            r["_when"] = r.get("applies_when") or None
            reqs.append(r)
    return stds, reqs


@functools.cache
def _rx(pattern: str) -> re.Pattern:
    """Compiled when a requirement first gets as far as its text test."""
    return re.compile(pattern)


def reset() -> None:
    catalogue.cache_clear()


def selected(only: list[str] | None) -> set[str]:
    stds, _ = catalogue()
    if not only:
        return set(stds)
    unknown = set(only) - set(stds)
    if unknown:
        raise ValueError(f"unknown standard(s): {', '.join(sorted(unknown))}; known: {', '.join(sorted(stds))}")
    return set(only)


def _text(f: Finding) -> str:
    c = f.classification
    return " | ".join(str(x) for x in (c.algorithm, c.params.get("input", ""), f.title))


def matches(r: dict, f: Finding, a: Asset | None) -> bool:
    if r.get("dimensions") and f.dimension not in r["dimensions"]:
        return False
    if r.get("verdicts") and f.verdict not in r["verdicts"]:
        return False
    if r.get("asset_types") and (a is None or a.type not in r["asset_types"]):
        return False
    if r.get("exposure") and (a is None or (f.context.exposure if f.context.exposure != "unknown" else a.exposure)
                              not in r["exposure"]):
        return False
    t = _text(f)
    if r["_any"] is None and is_setting(f):
        return False  # a transport setting is not an algorithm: only a requirement that names it covers it
    if r["_any"] is not None and not _rx(r["_any"]).search(t):
        return False
    if r["_none"] is not None and _rx(r["_none"]).search(t):
        return False
    if r.get("informational"):
        return True
    # a requirement without an explicit verdict list never flags a quantum-safe finding
    return bool(r.get("verdicts")) or f.verdict != "safe" or r["_none"] is not None


def apply(result: ScanResult, only: list[str] | None = None) -> None:
    stds, reqs = catalogue()
    use = selected(only)
    assets = {a.id: a for a in result.assets}
    for f in result.findings:
        f.standards = []
        if f.status != COUNTED:
            continue
        a = assets.get(f.asset_id)
        for r in reqs:
            if r["standard"] not in use or not matches(r, f, a):
                continue
            f.standards.append({"requirement": r["id"], "standard": r["standard"],
                                "name": stds[r["standard"]]["name"], "text": r["text"], "action": r["action"],
                                "date": str(r["date"]) if r.get("date") else "", "control": r.get("control", ""),
                                "informational": bool(r.get("informational")),
                                "sources": datastore.entry_sources(r)})
    result.deadlines = deadlines(result)
    result.settings["standards"] = sorted(use)
    result.settings["standards_versions"] = {s: {"name": stds[s]["name"], "version": stds[s].get("version", "")}
                                             for s in sorted(use)}


def deadlines(result: ScanResult, today: date | None = None) -> list[dict[str, Any]]:
    """One row per requirement that has findings, sorted by date."""
    today = today or date.today()
    rows: dict[str, dict[str, Any]] = {}
    for f in result.findings:
        for s in f.standards:
            if s.get("informational"):
                continue
            row = rows.setdefault(s["requirement"], {**{k: s[k] for k in ("requirement", "standard", "name", "text",
                                                                          "action", "date", "control", "sources")},
                                                     "findings": 0, "assets": set()})
            row["findings"] += 1
            row["assets"].add(f.asset_id)
    out = []
    for row in rows.values():
        row["assets"] = sorted(row["assets"])
        row["asset_count"] = len(row["assets"])
        if not row["date"]:  # a control with no date of its own
            row["days_left"] = None
            row["status"] = "no date"
        else:
            d = date.fromisoformat(row["date"])
            row["days_left"] = (d - today).days
            row["status"] = "passed" if d < today else "upcoming"
        out.append(row)
    return sorted(out, key=lambda r: (r["date"] or "9999", r["standard"]))
