"""Readiness scores from standards requirements, with the calculation shown.

The score of an asset is the mean of its standard scores, on the scale in
data/scoring.yaml (0 to 1000). A standard score is the weighted share of that
standard's requirements the asset meets. Every standard counts the same.

A requirement (data/standards/*.yaml) applies to an asset when the asset has a
counted finding in a dimension the requirement governs. It is met when no
counted finding of the asset falls under it. A requirement that governs several
dimensions is met in part when only some of them fail: each dimension counts
by its weight in data/scoring.yaml. A dimension failed only by what legacy
clients can reach (the offered tier) loses part of its share.

The weight of a requirement is its action weight times its date weight: a
date that has passed weighs most, a date ahead weighs less the further away it
is, a requirement without a date weighs least. Every weight is in
data/scoring.yaml.

Each subscore (key exchange, authentication, certificate chain, symmetric,
protocol) is the weighted share met over the requirements and findings of one
dimension, across all standards.

Groups (domain, system, overall) are exposure-weighted means of asset scores.
"""

from __future__ import annotations

import ipaddress
from collections import defaultdict
from datetime import date
from typing import Any

from kvant import datastore
from kvant.model import COUNTED, VERDICT_ORDER, Asset, Finding, ScanResult, worst

CRYPTO_DIMS = ("key_exchange", "authentication", "certificate_chain", "symmetric_hash", "protocol_hygiene")
NETWORK_TYPES = ("tls-endpoint", "ssh-endpoint", "ike-endpoint", "domain", "service-endpoint",
                 "identity-provider")


def cfg() -> dict[str, Any]:
    return datastore.load("scoring.yaml")


def top(c: dict[str, Any] | None = None) -> int:
    """The highest score on the scale."""
    return int((c or cfg())["scale"]["score"]["max"])


def band(score: float | None, c: dict[str, Any] | None = None) -> str:
    if score is None:
        return "Not scored"
    c = c or cfg()
    for b in sorted(c["bands"].values(), key=lambda b: -b["min"]):
        if score >= b["min"]:
            return b["label"]
    return ""


def band_colour(score: float | None, c: dict[str, Any] | None = None) -> str:
    """The verdict colour a score band is drawn in: safe, hybrid, vulnerable, weak or unknown."""
    if not isinstance(score, (int, float)):
        return "unknown"
    c = c or cfg()
    for b in sorted(c["bands"].values(), key=lambda b: -b["min"]):
        if score >= b["min"]:
            return b["colour"]
    return "unknown"


def is_critical(f: Finding) -> bool:
    """A HIGH finding: a broken algorithm or retired protocol that current clients get."""
    from kvant.findings import is_setting

    return f.status == COUNTED and f.verdict == "weak" and f.tier != "offered" and not is_setting(f)


def asset_verdict(counted: list[Finding]) -> str:
    """One verdict for an asset, from what current clients get.

    weak          a weak finding in the negotiated tier
    vulnerable    current clients negotiate classical key exchange, on this address or on another
                  address behind the same name
    hybrid        current clients negotiate hybrid or post-quantum key exchange, and something
                  else they get (the certificate, the handshake signature) is still classical
    safe          everything current clients get is post-quantum or quantum-resistant
    unknown       no finding carries a verdict

    An asset without key exchange findings (code, a key file) takes its worst counted finding.
    A finding without a verdict never hides one that has a verdict."""
    if not counted:
        return "unknown"
    from kvant.findings import is_setting

    neg = [f for f in counted if f.tier != "offered"] or counted
    # a transport setting (HSTS) is a finding of its own and says nothing about the algorithms in use
    known = [f for f in neg if f.verdict != "unknown" and not is_setting(f)]
    if not known:
        return "unknown"
    if any(f.verdict == "weak" for f in known):
        return "weak"
    kx = [f.verdict for f in known if f.dimension == "key_exchange"]
    if not kx:
        return worst(f.verdict for f in known)
    # Addresses behind one name that disagree: a client lands on either, so the asset is judged by the
    # address that negotiates classical key exchange, not by the one the scan reached first.
    kx += [f.verdict for f in known if f.rule_id == "KVANT-TLS-BACKENDS-INCONSISTENT"]
    if worst(kx) == "vulnerable":
        return "vulnerable"
    return "safe" if all(f.verdict == "safe" for f in known) else "hybrid"


# ---------------------------------------------------------------- requirements
def requirement_weight(r: dict[str, Any], today: date, c: dict[str, Any]) -> tuple[float, str]:
    """(weight, how it was worked out) of one requirement on a given day."""
    aw = c["action_weights"]
    action = float(aw.get(r.get("action") or "", aw["other"])["weight"])
    dw = c["date_weights"]
    if not r.get("date"):
        when, why = float(dw["none"]["weight"]), "no date"
    else:
        d = date.fromisoformat(str(r["date"]))
        if d < today:
            when, why = float(dw["passed"]["weight"]), f"passed {d}"
        else:
            years = (d - today).days / 365.25
            when = max(float(dw["floor"]["weight"]), 1.0 - years / float(dw["horizon"]["years"]))
            why = f"due {d}"
    return round(action * when, 3), f"{r.get('action') or 'other'} {action:g} x {why} {when:.2f}"


def _applies(r: dict[str, Any], a: Asset, dims: set[str], counted: list[Finding]) -> bool:
    if r.get("informational"):
        return False
    if r.get("_when"):
        # a rule on the parameters of one algorithm family applies only where that family is in use: an
        # asset without ML-KEM neither meets nor fails a rule about ML-KEM parameter sets
        from kvant import standards

        rx = standards._rx(r["_when"])
        if not any(rx.search(standards._text(f)) for f in counted):
            return False
    if r.get("asset_types") and a.type not in r["asset_types"]:
        return False
    if r.get("exposure") and a.exposure not in r["exposure"]:
        return False
    return bool(dims & set(r["dimensions"])) if r.get("dimensions") else bool(dims)


def requirement_rows(asset: Asset, findings: list[Finding], today: date, only: set[str] | None = None,
                     c: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """Every requirement that applies to the asset: its weight, the share met, and the findings under it."""
    from kvant import standards

    c = c or cfg()
    stds, reqs = standards.catalogue()
    tiers = {k: float(v["weight"]) for k, v in c["tiers"].items()}
    counted = [f for f in findings if f.status == COUNTED and f.verdict != "unknown"]
    dims = {f.dimension for f in counted}
    rows = []
    for r in reqs:
        if (only is not None and r["standard"] not in only) or not _applies(r, asset, dims, counted):
            continue
        hits = [f for f in counted if any(s["requirement"] == r["id"] for s in f.standards)]
        governed = sorted(dims & set(r["dimensions"])) if r.get("dimensions") else sorted(dims)
        lost_in = {d: max(tiers["offered" if f.tier == "offered" else "negotiated"] for f in hits if f.dimension == d)
                   for d in {f.dimension for f in hits}}
        # the share met: each governed dimension counts by its weight, and loses what its worst finding loses
        dw = {d: float(c["dimensions"].get(d, {}).get("weight", 1)) for d in governed}
        met = sum(dw[d] * (1.0 - lost_in.get(d, 0.0)) for d in governed) / sum(dw.values())
        w, why = requirement_weight(r, today, c)
        rows.append({"id": r["id"], "standard": r["standard"], "name": stds[r["standard"]]["name"],
                     "control": r.get("control", ""), "text": r["text"], "action": r.get("action", ""),
                     "date": str(r["date"]) if r.get("date") else "", "weight": w, "weight_calculation": why,
                     "met": round(met, 3), "findings": len(hits), "dimensions": governed,
                     "failed_in": sorted(lost_in), "lost_in": lost_in})
    return rows


def _share(rows: list[dict[str, Any]], met=lambda x: x["met"]) -> dict[str, Any] | None:
    tw = sum(x["weight"] for x in rows)
    if not rows or tw <= 0:
        return None
    return {"earned": sum(x["weight"] * met(x) for x in rows), "weight": tw,
            "met": sum(1 for x in rows if met(x) >= 1.0), "part": sum(1 for x in rows if 0 < met(x) < 1.0),
            "total": len(rows)}


def _scored(sh: dict[str, Any], mx: int) -> dict[str, Any]:
    s = round(mx * sh["earned"] / sh["weight"])
    return {"score": s, "met": sh["met"], "part": sh["part"], "total": sh["total"],
            "calculation": f"{mx} x {sh['earned']:.2f} / {sh['weight']:.2f} = {s} "
                           f"({sh['met']} of {sh['total']} requirements met, {sh['part']} in part)"}


def score_asset(asset: Asset, findings: list[Finding], today: date | None = None,
                only: set[str] | None = None) -> dict:
    c = cfg()
    mx = top(c)
    rows = requirement_rows(asset, findings, today or date.today(), only, c)
    total = _share(rows)
    critical = sum(1 for f in findings if is_critical(f))
    if total is None:
        return {"score": None, "band": band(None, c), "max": mx, "dimensions": {}, "standards": {},
                "requirements": [], "critical": critical,
                "calculation": "No standards requirement applies to the counted findings: not scored."}
    present = {f.dimension for f in findings if f.status == COUNTED and f.verdict != "unknown"}
    dims: dict[str, dict[str, Any]] = {}
    for d in CRYPTO_DIMS:
        if d not in present:
            continue
        sh = _share([x for x in rows if d in x["dimensions"]], lambda x, d=d: 1.0 - x["lost_in"].get(d, 0.0))
        if sh:
            dims[d] = {**_scored(sh, mx), "name": c["dimensions"][d]["name"], "earned": round(sh["earned"], 3),
                       "weight": round(sh["weight"], 3)}
    stds: dict[str, dict[str, Any]] = {}
    for sid in dict.fromkeys(x["standard"] for x in rows):
        mine = [x for x in rows if x["standard"] == sid]
        sh = _share(mine)
        if sh:
            stds[sid] = {**_scored(sh, mx), "name": mine[0]["name"], "earned": round(sh["earned"], 3),
                         "weight": round(sh["weight"], 3)}
    # every standard counts the same, however many requirements it has
    score = round(sum(d["score"] for d in stds.values()) / len(stds))
    out = {"score": score, "met": total["met"], "part": total["part"], "total": total["total"],
           "calculation": f"mean of {len(stds)} standard scores = {score} "
                          f"({total['met']} of {total['total']} requirements met, {total['part']} in part)"}
    return {**out, "band": band(out["score"], c), "max": mx, "dimensions": dims, "standards": stds,
            "requirements": [{k: x[k] for k in ("id", "standard", "name", "control", "text", "date", "weight",
                                                "weight_calculation", "met", "findings")} for x in rows],
            "critical": critical}


def aggregate(assets: list[Asset], label: str) -> dict[str, Any]:
    c = cfg()
    mx = top(c)
    scored = [a for a in assets if a.score.get("score") is not None]
    if not scored:
        return {"score": None, "band": band(None, c), "max": mx, "assets": len(assets), "scored": 0,
                "dimensions": {}, "standards": {}, "met": 0, "part": 0, "total": 0,
                "calculation": f"{label}: no scored assets."}
    w = {a.id: c["aggregation_weights"].get(a.exposure, c["aggregation_weights"]["unknown"])["weight"]
         for a in scored}
    tw = sum(w.values())
    s = round(sum(a.score["score"] * w[a.id] for a in scored) / tw)

    def part(key: str, names: list[str]) -> dict[str, Any]:
        rows: dict[str, Any] = {}
        for k in names:
            have = [a for a in scored if k in a.score.get(key, {})]
            if not have:
                continue
            dw = sum(w[a.id] for a in have)
            rows[k] = {"name": have[0].score[key][k]["name"],
                       "score": round(sum(a.score[key][k]["score"] * w[a.id] for a in have) / dw),
                       "met": sum(a.score[key][k]["met"] for a in have),
                       "part": sum(a.score[key][k].get("part", 0) for a in have),
                       "total": sum(a.score[key][k]["total"] for a in have), "assets": len(have)}
        return rows

    # a requirement is met overall when every asset it applies to meets it
    reqs: dict[str, dict[str, Any]] = {}
    for a in scored:
        for x in a.score.get("requirements", []):
            e = reqs.setdefault(x["id"], {**x, "assets": 0, "failing": 0, "best": 0.0})
            e["assets"] += 1
            e["failing"] += x["met"] < 1.0
            e["best"] = max(e["best"], x["met"])
            e["met"] = min(e["met"], x["met"])
    counts = defaultdict(int)
    for a in scored:
        counts[a.exposure] += 1
    expl = ", ".join(f"{n} {e} x{c['aggregation_weights'].get(e, c['aggregation_weights']['unknown'])['weight']}"
                     for e, n in sorted(counts.items()))
    return {"score": s, "band": band(s, c), "max": mx, "assets": len(assets), "scored": len(scored),
            "dimensions": part("dimensions", list(CRYPTO_DIMS)),
            "standards": part("standards", list(dict.fromkeys(k for a in scored for k in a.score.get("standards", {})))),
            "requirements": sorted(reqs.values(), key=lambda x: (x["met"], -x["weight"], x["date"] or "9999")),
            "met": sum(1 for x in reqs.values() if x["met"] >= 1.0),
            # in part: met on some assets, or met in part on the asset that does worst
            "part": sum(1 for x in reqs.values() if x["met"] < 1.0 and x["best"] > 0), "total": len(reqs),
            "critical": sum(a.score.get("critical", 0) for a in scored),
            "verdict": worst(a.verdict for a in scored),
            "calculation": f"{label}: exposure-weighted mean of {len(scored)} asset score(s) ({expl}) = {s}"}


def domain_of(asset: Asset, roots: list[str]) -> str:
    """The domain an asset is reported under: the scanned name it sits beneath, or its last two labels."""
    if asset.type not in NETWORK_TYPES:
        return ""
    host = asset.tags.get("host") or asset.name
    host = host.split("://")[-1].split("/")[0]
    if host.startswith("["):
        host = host[1:].split("]")[0]
    elif host.count(":") == 1:
        host = host.split(":")[0]
    host = host.lower().strip(".")
    try:
        ipaddress.ip_address(host)
        return "addresses"
    except ValueError:
        pass
    best = ""
    for r in roots:
        if (host == r or host.endswith("." + r)) and len(r) > len(best):
            best = r
    if best:
        return best
    labels = host.split(".")
    return ".".join(labels[-2:]) if len(labels) >= 2 else host


def _roots(result: ScanResult) -> list[str]:
    out = []
    for t in list(result.targets) + list(result.settings.get("scope_domains") or []):
        t = str(t).split("://")[-1].split("/")[0].split(":")[0].lower().strip(".")
        if "." in t and not t.replace(".", "").isdigit():
            out.append(t)
    return out


def scan_day(result: ScanResult) -> date:
    """The day the scan ran: date weights are taken on that day, so a saved result keeps its score."""
    try:
        return date.fromisoformat(str(result.started)[:10])
    except ValueError:
        return date.today()


def apply(result: ScanResult) -> None:
    today = scan_day(result)
    only = set(result.settings["standards"]) if result.settings.get("standards") else None
    by_asset: dict[str, list[Finding]] = defaultdict(list)
    for f in result.findings:
        by_asset[f.asset_id].append(f)
    for a in result.assets:
        counted = [f for f in by_asset[a.id] if f.status == COUNTED]
        a.verdict = asset_verdict(counted)
        a.score = score_asset(a, by_asset[a.id], today, only)
    own = [a for a in result.assets if a.type != "third-party"] or result.assets
    overall = aggregate(own, "overall")
    roots = _roots(result)
    by_domain: dict[str, list[Asset]] = defaultdict(list)
    for a in own:
        d = domain_of(a, roots)
        if d:
            by_domain[d].append(a)
            a.tags["domain"] = d
    vcount = {v: 0 for v in VERDICT_ORDER}
    for f in result.findings:
        if f.status == COUNTED:
            vcount[f.verdict] += 1
    result.summary.update({
        "overall": overall,
        "domains": {k: aggregate(v, f"domain {k}") for k, v in sorted(by_domain.items())},
        "systems": {k: aggregate(v, f"system {k}") for k, v in _group(own, "system").items()},
        "verdict_counts": vcount,
        "asset_verdicts": {v: sum(1 for a in own if a.verdict == v and a.score.get("score") is not None)
                           for v in VERDICT_ORDER},
        "critical": sum(1 for f in result.findings if is_critical(f)),
        "assets": len(result.assets), "findings": len(result.findings), "counted": sum(vcount.values()),
        "method": cfg()["scale"]["score"]["method"],
    })


def _group(assets: list[Asset], key: str) -> dict[str, list[Asset]]:
    g: dict[str, list[Asset]] = defaultdict(list)
    for a in assets:
        g[getattr(a, key) or "unassigned"].append(a)
    return dict(sorted(g.items()))
