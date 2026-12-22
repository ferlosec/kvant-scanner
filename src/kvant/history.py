"""Scan history (SQLite, owner-only), diffs between scans and trends."""

from __future__ import annotations

import gzip
import json
import os
import re
import sqlite3
from pathlib import Path
from typing import Any

from kvant.config import data_dir
from kvant.model import VERDICT_ORDER, Finding, ScanResult


def db_path() -> Path:
    return data_dir() / "history.db"


def _conn() -> sqlite3.Connection:
    p = db_path()
    new = not p.exists()
    c = sqlite3.connect(p)
    if new and os.name == "posix":
        os.chmod(p, 0o600)
    c.execute("CREATE TABLE IF NOT EXISTS scans (id INTEGER PRIMARY KEY, started TEXT, finished TEXT, label TEXT, "
              "targets TEXT, score REAL, counts TEXT, result BLOB)")
    _migrate(c)
    return c


SCHEMA = 6  # 2: the score column holds scores of the requirements method


def _migrate(c: sqlite3.Connection) -> None:
    """Scores saved under an earlier method are worked out again, once, so the trend is on one scale."""
    if c.execute("PRAGMA user_version").fetchone()[0] >= SCHEMA:
        return
    for sid, blob in c.execute("SELECT id, result FROM scans").fetchall():
        try:
            r = rescore(ScanResult.from_json(gzip.decompress(blob).decode()))
        except Exception:  # noqa: BLE001, S112 - a row that cannot be read keeps its old score  # nosec B112
            continue
        c.execute("UPDATE scans SET score = ? WHERE id = ?", ((r.summary.get("overall") or {}).get("score"), sid))
    c.execute(f"PRAGMA user_version = {SCHEMA}")
    c.commit()



def save(r: ScanResult, label: str = "") -> int:
    with _conn() as c:
        cur = c.execute("INSERT INTO scans (started, finished, label, targets, score, counts, result) "
                        "VALUES (?,?,?,?,?,?,?)",
                        (r.started, r.finished, label, json.dumps(r.targets),
                         (r.summary.get("overall") or {}).get("score"), json.dumps(r.summary.get("verdict_counts", {})),
                         gzip.compress(r.to_json().encode())))
        return int(cur.lastrowid)


def listing(label: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
    with _conn() as c:
        q = "SELECT id, started, finished, label, targets, score, counts FROM scans"
        args: tuple = ()
        if label is not None:
            q += " WHERE label = ?"
            args = (label,)
        rows = c.execute(q + " ORDER BY id DESC LIMIT ?", args + (limit,)).fetchall()
    return [{"id": r[0], "started": r[1], "finished": r[2], "label": r[3], "targets": json.loads(r[4] or "[]"),
             "score": r[5], "counts": json.loads(r[6] or "{}")} for r in rows]


def get(scan_id: int) -> ScanResult:
    with _conn() as c:
        row = c.execute("SELECT result FROM scans WHERE id = ?", (scan_id,)).fetchone()
    if not row:
        raise KeyError(f"no scan {scan_id}")
    return rescore(ScanResult.from_json(gzip.decompress(row[0]).decode()))


def rescore(r: ScanResult) -> ScanResult:
    """A result saved under an earlier scoring method, scored again by the current one from its own findings."""
    from kvant import catalogue, scoring, standards

    if r.summary.get("method") == scoring.cfg()["scale"]["score"]["method"]:
        return r
    standards.apply(r, r.settings.get("standards") or None)
    catalogue.apply(r)
    scoring.apply(r)
    for k in ("sentences", "facts"):
        r.summary.pop(k, None)
    return r


def previous(label: str) -> ScanResult | None:
    rows = listing(label, 1)
    return get(rows[0]["id"]) if rows else None


def trend(label: str | None = None, limit: int = 50, targets: list[str] | None = None,
          upto: int | None = None) -> list[tuple[str, float]]:
    """Scores over time, oldest first. With `targets`, only scans of exactly those targets: a score moves
    with what was scanned, so scans of different targets are not one series. `upto` ends it at that scan."""
    want = None if targets is None else sorted(targets)
    return [(r["started"], r["score"]) for r in reversed(listing(label, limit)) if r["score"] is not None
            and (want is None or sorted(r["targets"]) == want) and (upto is None or r["id"] <= upto)]


# ---------------------------------------------------------------- diff
def key(f: Finding) -> tuple:
    """Stable across scans and across checkouts: no line numbers, no temp paths."""
    e = f.evidence[0] if f.evidence else None
    loc = re.sub(r":\d+$", "", e.location) if e else ""
    return (f.dimension, f.classification.rule, f.classification.algorithm, loc,
            (e.excerpt.strip() if e and e.kind in ("file", "config") else ""))


def diff(old: ScanResult, new: ScanResult) -> dict[str, Any]:
    a = {key(f): f for f in old.findings}
    b = {key(f): f for f in new.findings}
    rank = VERDICT_ORDER.index
    out: dict[str, list] = {"new": [], "removed": [], "improved": [], "regressed": []}
    for k, f in b.items():
        if k not in a:
            out["new"].append(_brief(f))
        elif rank(f.verdict) < rank(a[k].verdict):
            out["regressed"].append({**_brief(f), "was": a[k].verdict})
        elif rank(f.verdict) > rank(a[k].verdict):
            out["improved"].append({**_brief(f), "was": a[k].verdict})
    for k, f in a.items():
        if k not in b:
            out["removed"].append(_brief(f))
    so, sn = (old.summary.get("overall") or {}).get("score"), (new.summary.get("overall") or {}).get("score")
    regressions = out["regressed"] + [x for x in out["new"] if x["verdict"] in ("weak", "vulnerable")
                                      and x["status"] == "counted"]
    return {**out, "score_old": so, "score_new": sn,
            "score_change": round(sn - so) if so is not None and sn is not None else None,
            "regressions": regressions}


def _brief(f: Finding) -> dict[str, Any]:
    e = f.evidence[0] if f.evidence else None
    return {"id": f.id, "asset": f.asset_id, "title": f.title, "verdict": f.verdict, "status": f.status,
            "location": e.location if e else ""}
