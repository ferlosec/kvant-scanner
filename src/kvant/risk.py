"""Harvest-now-decrypt-later exposure, time-to-risk and crypto agility.

Time-to-risk follows Mosca's inequality: with shelf life x (years the data
must stay secret), migration time y (years to move off quantum-vulnerable
crypto) and z (years until a cryptographically relevant quantum computer),
data is exposed when x + y > z. All inputs come from data/risk.yaml and can
be overridden per scope file (`assumptions:`). Every result carries the
numbers it used.
"""

from __future__ import annotations

import copy
from datetime import date
from typing import Any

from kvant import datastore
from kvant.model import COUNTED, Asset, Finding, ScanResult

AGILITY_ORDER = ["code", "library", "unknown", "config"]  # hardest first


def assumptions(overrides: dict[str, Any] | None = None) -> dict[str, Any]:
    d = copy.deepcopy(datastore.load("risk.yaml"))
    a = {
        "quantum_computer": {k: d["threat_window"]["quantum_computer"][k] for k in ("earliest", "likely", "latest")},
        "shelf_life_years": {k: v["years"] for k, v in d["shelf_life_years"].items()},
        "migration_years": {k: v["years"] for k, v in d["migration_years"].items()},
        "hndl_exposure_weight": {k: v["weight"] for k, v in d["hndl_exposure_weight"].items()},
        "hndl_levels": {k: v["min"] for k, v in d["hndl_levels"].items()},
        "hndl_shelf_weight": {k: {"min_years": v["min_years"], "weight": v["weight"]}
                              for k, v in d["hndl_shelf_weight"].items()},
        "hndl_tier_weight": {k: v["weight"] for k, v in d["hndl_tier_weight"].items()},
        "overridden": [],
    }
    for key, val in (overrides or {}).items():
        if key in ("quantum_computer", "shelf_life_years", "migration_years") and isinstance(val, dict):
            for k, v in val.items():
                a[key][k] = v
                a["overridden"].append(f"{key}.{k}")
    return a


def _quantum_relevant(f: Finding) -> bool:
    return f.status == COUNTED and f.dimension in ("key_exchange", "authentication", "certificate_chain") and \
        f.verdict in ("weak", "vulnerable")


HNDL_ORDER = ["none", "low", "medium", "high", "critical"]


def hndl(asset: Asset, findings: list[Finding], a: dict[str, Any]) -> dict[str, Any]:
    """Recorded traffic today, decrypted later: only key exchange matters, only where the
    channel carries data, and more the longer that data must stay secret."""
    kex = [f for f in findings if f.status == COUNTED and f.dimension == "key_exchange"
           and f.verdict in ("weak", "vulnerable")]
    if not kex:
        return {"level": "none", "score": 0.0,
                "why": "No classical key exchange observed on this asset."}
    carrying = [f.context.data_carrying for f in kex]
    dc = 1.0 if any(c is True for c in carrying) else (0.0 if all(c is False for c in carrying) else 0.5)
    exp = asset.exposure if asset.exposure in a["hndl_exposure_weight"] else "unknown"
    ew = a["hndl_exposure_weight"][exp]
    dclass = asset.data_class or "unknown"
    years = a["shelf_life_years"].get(dclass, a["shelf_life_years"]["unknown"])
    sname, sw = next(((k, v["weight"]) for k, v in sorted(a["hndl_shelf_weight"].items(),
                                                           key=lambda kv: -kv[1]["min_years"])
                      if years >= v["min_years"]), ("public", 0.0))
    tier = "negotiated" if any(f.tier != "offered" for f in kex) else "offered"
    tw = a["hndl_tier_weight"][tier]
    score = round(ew * dc * sw * tw, 2)
    level = next((lv for lv, mn in sorted(a["hndl_levels"].items(), key=lambda kv: -kv[1]) if score >= mn), "none")
    who = "current clients" if tier == "negotiated" else "legacy clients only"
    return {"level": level, "score": score, "exposure": exp, "exposure_weight": ew, "data_carrying": dc,
            "shelf_life_years": years, "shelf_weight": sw, "tier": tier, "tier_weight": tw,
            "why": f"{len(kex)} classical key exchange finding(s) reaching {who} (weight {tw}); "
                   f"exposure {exp} (weight {ew}) x data-carrying {dc} x shelf life {years:g} years, "
                   f"{sname} (weight {sw}) = {score}."}


def agility(findings: list[Finding]) -> dict[str, Any]:
    needs = [f for f in findings if f.status == COUNTED and f.verdict in ("weak", "vulnerable", "unknown")]
    counts: dict[str, int] = {}
    for f in needs:
        counts[f.agility] = counts.get(f.agility, 0) + 1
    hardest = next((k for k in AGILITY_ORDER if counts.get(k)), "config" if not needs else "unknown")
    return {"hardest": hardest, "counts": counts, "findings_needing_change": len(needs)}


def time_to_risk(asset: Asset, findings: list[Finding], a: dict[str, Any], today: date | None = None) -> dict[str, Any]:
    today = today or date.today()
    rel = [f for f in findings if _quantum_relevant(f)]
    if not rel:
        return {"status": "not-applicable", "why": "No classical key exchange or signature in use."}
    dclass = asset.data_class or "unknown"
    x = a["shelf_life_years"].get(dclass, a["shelf_life_years"]["unknown"])
    ag = agility(rel)["hardest"]
    y = a["migration_years"].get(ag, a["migration_years"]["unknown"])
    yr = today.year + (today.timetuple().tm_yday / 365.0)
    z = {k: round(v - yr, 1) for k, v in a["quantum_computer"].items()}
    xy = round(x + y, 1)
    if xy >= z["latest"]:
        status = "exposed"
    elif xy >= z["likely"]:
        status = "exposed-likely"
    elif xy >= z["earliest"]:
        status = "at-risk"
    else:
        status = "within-window"
    margin = round(z["likely"] - xy, 1)
    return {"status": status, "x_shelf_life": x, "data_class": dclass, "y_migration": y, "agility": ag,
            "z_years": z, "x_plus_y": xy, "margin_years_likely": margin,
            "why": f"x (shelf life, {dclass}) {x} + y (migration, {ag}) {y} = {xy} years; "
                   f"z to a quantum computer: earliest {z['earliest']}, likely {z['likely']}, latest {z['latest']} years. "
                   + {"exposed": "x + y exceeds even the latest estimate.",
                      "exposed-likely": "x + y exceeds the likely estimate.",
                      "at-risk": "x + y exceeds the earliest estimate.",
                      "within-window": "x + y is inside the earliest estimate."}[status]}


def apply(result: ScanResult, overrides: dict[str, Any] | None = None, today: date | None = None) -> None:
    a = assumptions(overrides)
    by_asset: dict[str, list[Finding]] = {}
    for f in result.findings:
        by_asset.setdefault(f.asset_id, []).append(f)
    for asset in result.assets:
        fs = by_asset.get(asset.id, [])
        asset.risk = {"hndl": hndl(asset, fs, a), "time_to_risk": time_to_risk(asset, fs, a, today),
                      "agility": agility(fs)}
    levels = [x.risk["hndl"]["level"] for x in result.assets if x.type != "third-party"] or ["none"]
    result.summary["hndl"] = {"level": max(levels, key=HNDL_ORDER.index),
                              "counts": {lv: levels.count(lv) for lv in HNDL_ORDER}}
    result.settings["assumptions"] = {k: v for k, v in a.items()}
    result.settings["assumption_sources"] = datastore.entry_sources(
        datastore.load("risk.yaml")["threat_window"]["quantum_computer"])
