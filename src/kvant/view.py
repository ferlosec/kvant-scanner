"""What a result shows, worked out once for the terminal, the web console and the reports.

Nothing here decides a verdict or a score. It reads the structured probe results
and findings an asset already carries and turns them into the cells of a row.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from kvant import datastore
from kvant.model import COUNTED, Asset, Finding, ScanResult

# Finding class names on the console, from the internal class codes.
CHIP = {"safe": "PQ", "hybrid": "PQ combined", "vulnerable": "Classical", "weak": "Broken", "unknown": "Not determined"}
NETWORK = ("tls-endpoint", "ssh-endpoint", "ike-endpoint", "service-endpoint")


def _suite_kx(cipher: str) -> str:
    from kvant.net.findings import suite_parts

    return (suite_parts(cipher)[0] or "").replace("_", " ")


def key_exchange(a: Asset, findings: list[Finding] | None = None) -> tuple[str, str]:
    """(negotiated, fallback) as short text. Fallback is '' when there is nothing separate to say."""
    tls = a.details.get("tls") or {}
    kx = tls.get("key_exchange") or {}
    if kx:
        neg = kx.get("negotiated") or {}
        if neg.get("result") == "accepted":
            n = neg.get("group") or _suite_kx(neg.get("cipher", "")) or "inconclusive"
        else:
            n = "inconclusive" if neg.get("result") in (None, "", "inconclusive", "not tested") else "refused"
        fb = kx.get("fallback") or {}
        status = kx.get("status", "")
        if n == "refused" and fb.get("result") == "accepted":
            # The browser-class offer was refused, yet an older offer connects: show what that one gets.
            f = fb.get("group") or _suite_kx(fb.get("cipher", "")) or "classical"
            if fb.get("version"):
                f += f" ({fb['version']})"
            return n, f
        if status == "pq-enforced":
            f = "classical refused"
        elif status == "pq-with-fallback":
            f = fb.get("group") or _suite_kx(fb.get("cipher", "")) or "classical"
            if fb.get("version") and fb.get("version") != neg.get("version"):
                f += f" ({fb['version']})"
        elif fb.get("result") == "inconclusive":
            f = "inconclusive"
        else:
            f = ""
        return n, f
    ssh = a.details.get("ssh") or {}
    if ssh:
        n = (ssh.get("negotiated") or {}).get("kex") or "inconclusive"
        fb = ssh.get("fallback") or {}
        algs = fb.get("algorithms") or []
        f = algs[0] if fb.get("result") == "accepted" and algs and algs[0] != n else ""
        return n, f
    for f in findings or []:
        if f.dimension == "key_exchange" and f.status == COUNTED and f.tier != "offered":
            return f.classification.params.get("input") or f.classification.algorithm, ""
    return "", ""


def certificate(a: Asset, findings: list[Finding] | None = None) -> tuple[str, str]:
    """(key, signature) of the certificate or host key the asset presents."""
    ssh = a.details.get("ssh") or {}
    if ssh:
        x = ssh.get("exchange") or {}
        return (x.get("host_key") or {}).get("type", "") or (ssh.get("negotiated") or {}).get("hostkey", ""), \
            x.get("signature", "") or ""
    leaf = leaf_certificate(findings or [])
    if leaf:
        return leaf.get("key", {}).get("name", ""), leaf.get("signature", {}).get("name", "")
    tls = a.details.get("tls") or {}
    return ((tls.get("authentication") or {}).get("negotiated") or {}).get("leaf_key", ""), ""


def chain(findings: list[Finding]) -> list[dict[str, Any]]:
    """Each certificate the asset presented, once, in chain order, from the findings' evidence."""
    seen: dict[str, dict[str, Any]] = {}
    for f in findings:
        for e in f.evidence:
            if e.kind == "certificate" and "chain[" in e.location and e.data.get("sha256"):
                pos = e.location.split("chain[")[1].split("]")[0]
                role = e.location.rsplit(" ", 1)[-1]
                seen.setdefault(e.data["sha256"], {**e.data, "position": int(pos) if pos.isdigit() else 0,
                                                   "role": role})
    return sorted(seen.values(), key=lambda c: c["position"])


def leaf_certificate(findings: list[Finding]) -> dict[str, Any] | None:
    cs = chain(findings)
    return cs[0] if cs else None


def backends(a: Asset) -> tuple[int, int] | None:
    """(addresses that negotiate post-quantum, addresses that answered), or None when not probed."""
    rows = [b for b in ((a.details.get("tls") or {}).get("backends") or []) if b.get("result") == "accepted"]
    if not rows:
        return None
    return sum(1 for b in rows if b.get("pq")), len(rows)


def split_checked(r: ScanResult) -> tuple[list[Asset], list[tuple[Asset, str]]]:
    """Assets that were checked, and (asset, reason) for those that were not.

    An asset with no counted finding and no verdict was never inspected: it is listed
    once as not checked, with the reason, and not as an inconclusive row."""
    counted = {f.asset_id for f in r.findings if f.status == COUNTED}
    checked, skipped = [], []
    probed_hosts = {x.name.rsplit(":", 1)[0] for x in r.assets if x.type != "domain" and ":" in x.name
                    and (x.id in counted or x.verdict != "unknown")}
    for a in r.assets:
        if a.id in counted or a.verdict != "unknown":
            checked.append(a)
            continue
        if a.type == "domain" and a.name in probed_hosts:
            continue  # the name itself has nothing to inspect, and its endpoints are in the table
        reason = a.scan_notes[0] if a.scan_notes else {
            "failed": "the check failed", "skipped": "skipped", "partial": "no service answered",
        }.get(a.scan_status, "no service found")
        skipped.append((a, reason.rstrip(".")))
    return checked, skipped


def elapsed(r: ScanResult) -> str:
    s = r.settings.get("elapsed_seconds")
    if not isinstance(s, (int, float)):
        try:
            s = (datetime.fromisoformat(r.finished) - datetime.fromisoformat(r.started)).total_seconds()
        except (ValueError, TypeError):
            return ""
    if s < 60:
        return f"{s:.1f}s" if s < 10 else f"{s:.0f}s"
    return f"{int(s // 60)}m {int(s % 60):02d}s"


def handshakes(r: ScanResult) -> int:
    """Connections the TLS probes opened, over all assets."""
    return sum(int((a.details.get("tls") or {}).get("connections") or 0) for a in r.assets)


def deadline_rows(r: ScanResult) -> list[dict[str, Any]]:
    """One row per standard: its most pressing requirement that has findings, and how many more there are."""
    by: dict[str, list[dict[str, Any]]] = {}
    for d in r.deadlines:
        by.setdefault(d["standard"], []).append(d)
    out = []
    for rows in by.values():
        rows = sorted(rows, key=lambda d: (d["date"] or "9999", -d["asset_count"]))
        first = dict(rows[0])
        first["more"] = len(rows) - 1
        first["all_assets"] = len({a for d in rows for a in d["assets"]})
        first["when"] = {"passed": "passed", "no date": "no date"}.get(first["status"], f"{first['days_left']} days")
        out.append(first)
    return sorted(out, key=lambda d: (d["date"] or "9999", d["name"]))


def kx_status(a: Asset) -> str:
    """The key exchange status of a network asset, '' for anything else."""
    d = a.details or {}
    return ((d.get("tls") or {}).get("key_exchange") or {}).get("status") or (d.get("ssh") or {}).get("status") or ""


def exposure_graph(r: ScanResult) -> dict[str, Any]:
    """Assets joined by what they share: the same certificate public key, or the same issuing CA.

    A key or CA is a node only when it links something: a key shared by two or more
    assets, a CA that issued for at least one. Compromise or replacement of a shared
    node touches every asset joined to it."""
    by_asset: dict[str, list[Finding]] = {}
    for f in r.findings:
        by_asset.setdefault(f.asset_id, []).append(f)
    keys: dict[str, dict[str, Any]] = {}
    cas: dict[str, dict[str, Any]] = {}
    assets = []
    for a in r.assets:
        leaf = leaf_certificate(by_asset.get(a.id, []))
        if not leaf:
            continue
        kid = leaf.get("key_sha256") or leaf.get("sha256", "")
        issuer = "self-signed" if leaf.get("self_signed") else leaf.get("issuer", "")
        assets.append({"id": a.id, "name": a.name, "verdict": a.verdict, "key": kid, "ca": issuer,
                       "keyname": leaf.get("key", {}).get("name", "")})
        if kid:
            k = keys.setdefault(kid, {"id": kid, "label": leaf.get("key", {}).get("name", "key"), "assets": []})
            k["assets"].append(a.id)
        if issuer:
            c = cas.setdefault(issuer, {"id": issuer, "label": _cn(issuer), "assets": []})
            c["assets"].append(a.id)
    shared = {k: v for k, v in keys.items() if len(v["assets"]) > 1}
    for a in assets:
        if a["key"] not in shared:
            a["key"] = ""
    return {"assets": sorted(assets, key=lambda a: (a["ca"], a["key"], a["name"])),
            "keys": sorted(shared.values(), key=lambda k: -len(k["assets"])),
            "cas": sorted(cas.values(), key=lambda c: -len(c["assets"]))}


def _cn(dn: str) -> str:
    """The common name of a distinguished name, or its organisation, or the whole thing."""
    parts = dict(p.split("=", 1) for p in dn.replace("\\,", " ").split(",") if "=" in p)
    return parts.get("CN") or parts.get("O") or dn


# The tone a key exchange status is drawn in on the console; labels come from data/strings.yaml.
STATUS_TONE = {"pq-required": "safe", "pq-negotiated": "hybrid", "pq-unused": "vulnerable", "classical-only": "weak",
               "not-determined": "unknown"}


def status(a: Asset) -> dict[str, str]:
    """Label, tone and one-line meaning of a network asset's key exchange status; empty for anything else."""
    from kvant import present
    from kvant import strings as S

    if not kx_status(a):
        return {"id": "", "label": "", "tone": "unknown", "text": ""}
    vid = present.kx(a)  # the worst of its addresses, as the terminal prints it
    e = S.table()["key_exchange"]["verdicts"][vid]
    return {"id": vid, "label": e["label"], "tone": STATUS_TONE[vid], "text": e["help"]}


def posture(assets: list[Asset]) -> list[dict[str, Any]]:
    """How many endpoints sit in each key exchange verdict, best first; verdicts with none are left out."""
    from kvant import strings as S

    counts: dict[str, int] = {}
    for a in assets:
        vid = status(a)["id"]
        if vid:
            counts[vid] = counts.get(vid, 0) + 1
    total = sum(counts.values())
    out = []
    for vid in sorted(counts, key=S.rank, reverse=True):
        e = S.table()["key_exchange"]["verdicts"][vid]
        out.append({"id": vid, "label": e["label"], "tone": STATUS_TONE[vid], "text": e["help"], "n": counts[vid],
                    "pct": round(100 * counts[vid] / total)})
    return out


def targets_line(r: ScanResult) -> str:
    """The scan's targets in one short line that is never cut: the first, and how many more."""
    ts = list(r.targets) or ([r.scope_file] if r.scope_file else [])
    if not ts:
        return ""
    return ts[0] if len(ts) == 1 else f"{ts[0]} and {len(ts) - 1} more"


def inventory(r: ScanResult, limit: int = 10) -> list[dict[str, Any]]:
    """Algorithms seen in counted findings: how many assets use each and the worst verdict it got."""
    from kvant.model import VERDICT_ORDER

    seen: dict[str, dict[str, Any]] = {}
    for f in r.findings:
        alg = f.classification.algorithm
        if f.status != COUNTED or not alg or str(f.classification.rule).startswith("checks:"):
            continue  # a check (TLS 1.3 missing, chain invalid) is a finding but not an algorithm
        e = seen.setdefault(alg, {"name": alg, "assets": set(), "findings": 0, "verdict": f.verdict})
        e["assets"].add(f.asset_id)
        e["findings"] += 1
        if VERDICT_ORDER.index(f.verdict) < VERDICT_ORDER.index(e["verdict"]):
            e["verdict"] = f.verdict
    rows = sorted(seen.values(), key=lambda e: (-len(e["assets"]), VERDICT_ORDER.index(e["verdict"]), e["name"]))[:limit]
    top = max((len(e["assets"]) for e in rows), default=1)
    return [{**e, "assets": len(e["assets"]), "pct": round(100 * len(e["assets"]) / top)} for e in rows]


# ---------------------------------------------------------------- checks: the scan as pass and fail
def grade(score: float | None) -> str:
    """The letter for a score, from data/scoring.yaml (grades)."""
    if score is None:
        return "-"
    rows = sorted(datastore.load("scoring.yaml")["grades"].items(), key=lambda kv: -kv[1]["min"])
    return next((g for g, e in rows if score >= e["min"]), rows[-1][0])


def severity(f: Finding) -> str:
    """high, medium or low for a finding that counts against the score; pass; or info (scoring.yaml)."""
    if f.status != COUNTED or f.verdict == "unknown":
        return "info"
    if f.verdict in ("safe", "hybrid"):
        return "pass"
    from kvant.findings import check_spec, is_setting

    if is_setting(f):  # a setting carries the severity its check names, never the one of a broken algorithm
        return check_spec(f.classification.rule[7:]).get("severity", "medium")
    for sid, e in datastore.load("scoring.yaml")["severities"].items():
        if [f.verdict, f.tier] in e["match"]:
            return sid
    return "info"


def checks(r: ScanResult) -> dict[str, Any]:
    """Every catalogue ID the scan produced, as one check: failed with a severity, passed, or a note.

    A check fails when any asset has a counted weak or vulnerable finding under it, and takes the worst
    severity among them. The two explanations come from the catalogue."""
    from kvant import catalogue

    sc = datastore.load("scoring.yaml")
    sev_order = [*sc["severities"], "pass", "info"]
    names = {a.id: a.name for a in r.assets}
    by: dict[str, dict[str, Any]] = {}
    for f in r.findings:
        rid = f.rule_id or "KVANT-OTHER"
        e = catalogue.get(rid) or catalogue.get("KVANT-OTHER") or {}
        c = by.setdefault(rid, {"id": rid, "title": e.get("title", f.title), "means": e.get("means", ""),
                                "why": e.get("why", f.why), "dims": {}, "rows": [], "sev": "info"})
        s = severity(f)
        if sev_order.index(s) < sev_order.index(c["sev"]):
            c["sev"] = s
        c["dims"][f.dimension] = c["dims"].get(f.dimension, 0) + 1
        c["rows"].append({"asset": names.get(f.asset_id, f.asset_id), "asset_id": f.asset_id, "sev": s,
                          "what": f.title, "verdict": f.verdict})
    out: dict[str, Any] = {"failed": [], "passed": [], "notes": []}
    cats = {d: {"id": d, "name": e["name"], "help": e.get("help", ""), "passed": 0, "failed": 0}
            for d, e in sc["dimensions"].items()}
    for c in by.values():
        dim = max(c.pop("dims").items(), key=lambda kv: kv[1])[0]
        c["category"] = dim
        c["category_name"] = cats.get(dim, {}).get("name", dim)
        state = "passed" if c["sev"] == "pass" else "notes" if c["sev"] == "info" else "failed"
        # the assets a failed check names are the ones that fail it, worst first; no asset twice
        keep = [x for x in c["rows"] if state != "failed" or x["sev"] not in ("pass", "info")]
        keep.sort(key=lambda x: sev_order.index(x["sev"]))
        seen: set[str] = set()
        c["assets"] = [x for x in keep if not (x["asset_id"] in seen or seen.add(x["asset_id"]))]
        del c["rows"]
        out[state].append(c)
        if dim in cats and state != "notes":
            cats[dim][state] += 1
    out["failed"].sort(key=lambda c: (sev_order.index(c["sev"]), -len(c["assets"]), c["id"]))
    for k in ("passed", "notes"):
        out[k].sort(key=lambda c: (c["category"], c["id"]))
    score = (r.summary.get("overall") or {}).get("score")
    out["categories"] = [c for c in cats.values() if c["passed"] or c["failed"]]
    out["strong"] = [c["name"] for c in out["categories"] if not c["failed"]]
    out["by_severity"] = [{"id": s, "help": e["help"],
                           "count": sum(1 for c in out["failed"] if c["sev"] == s)} for s, e in sc["severities"].items()]
    out["grade"], out["score"] = grade(score), score
    out["total"] = len(out["failed"]) + len(out["passed"])
    return out
