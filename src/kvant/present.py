"""One model of a scan for the terminal, the web console and the report.

Every verdict here is one of the labels in data/strings.yaml, and every
evidence row names the probe that produced it, so a verdict on screen can be
traced to the lines under it."""

from __future__ import annotations

import re
from typing import Any

from kvant import datastore, view
from kvant import strings as S
from kvant.model import COUNTED, Asset, Finding, ScanResult

t = S.t


def _v(kind: str, vid: str) -> dict[str, str]:
    return {"id": vid, "label": S.label(kind, vid), "colour": S.colour(kind, vid)}


def _version(v: str) -> str:
    return v.replace("TLSv", "TLS ").replace("SSLv", "SSL ") if v else ""


def _result(v: Any) -> str:
    return S.table()["result"].get(str(v or ""), str(v or ""))


# ---------------------------------------------------------------- verdicts
def address_rows(a: Asset) -> list[dict[str, Any]]:
    """Each address that answered for a service, with its own key exchange verdict."""
    out = []
    for b in (a.details.get("tls") or {}).get("backends") or []:
        if b.get("result") != "accepted":
            continue
        if b.get("status"):
            vid = S.kx_verdict(b["status"])
        elif b.get("pq"):
            vid = "pq-negotiated"
        else:
            # the address completed a classical handshake: that is the verdict unless it took a PQ group on request
            vid = "pq-unused" if b.get("pq_on_request") else "classical-only"
        out.append({"address": b["address"], "group": b.get("group", ""), "verdict": _v("key_exchange", vid),
                    "probe": b.get("probe", "modern")})
    return out


def kx(a: Asset, fs: list[Finding] | None = None) -> str:
    """The key exchange verdict id of a service: the worst of its addresses."""
    status = view.kx_status(a)
    if status:
        vids = [S.kx_verdict(status)] + [x["verdict"]["id"] for x in address_rows(a)[1:]]
        return min(vids, key=S.rank)
    # no recorded status: the verdict comes from the key exchange findings current clients get
    got = [f.verdict for f in fs or [] if f.dimension == "key_exchange" and f.status == COUNTED and f.tier != "offered"]
    if any(v in ("weak", "vulnerable") for v in got):
        return "classical-only"
    if any(v in ("safe", "hybrid") for v in got):
        return "pq-negotiated"
    return "not-determined"


def auth(a: Asset, fs: list[Finding] | None = None) -> str:
    tls = a.details.get("tls") or {}
    if tls:
        vid = S.auth_verdict((tls.get("authentication") or {}).get("status", ""))
        if vid != "not-determined":
            return vid
    got = [f.verdict for f in fs or [] if f.dimension in ("authentication", "certificate_chain") and f.status == COUNTED
           and f.verdict != "unknown"]
    if not got:
        return "not-determined"
    if all(v == "safe" for v in got):
        return "pq"
    return "mixed" if any(v in ("safe", "hybrid") for v in got) else "classical"


# ---------------------------------------------------------------- evidence
def _row(label: str, value: str, probe: str = "", inline: bool = False) -> dict[str, Any]:
    return {"label": label, "value": value, "probe": probe, "inline": inline}


def _tls_evidence(a: Asset, tls: dict[str, Any], fs: list[Finding]) -> list[dict[str, Any]]:
    from kvant.classify import is_pq

    k = tls.get("key_exchange") or {}
    neg, pref, fb = k.get("negotiated") or {}, k.get("preferred") or {}, k.get("fallback") or {}
    rows = []
    if neg.get("result") == "accepted":
        parts = [neg.get("group") or view.key_exchange(a, fs)[0], _version(neg.get("version", "")),
                 S.table()["strength"].get(neg.get("strength", ""), ""), t("evidence.offer")]
    else:
        parts = [_result(neg.get("result")), t("evidence.offer")]
    rows.append(_row(t("evidence.negotiated"), ", ".join(p for p in parts if p), neg.get("probe", "modern")))
    rows.append(_row(t("evidence.preferred"), pref.get("group") or _result(pref.get("result") if pref.get("result") in
                                                                           S.table()["result"] else ""),
                     pref.get("probe", "")))
    groups = [(g, e) for g, e in (k.get("supported") or {}).items() if is_pq(g)]
    marks = {"accepted": "+", "rejected": "-"}
    rows.append(_row(t("evidence.pq_groups"),
                     "  ".join(marks.get(e.get("result"), "?") + g for g, e in groups) or t("evidence.none"),
                     ", ".join(dict.fromkeys(e.get("probe", "") for _, e in groups if e.get("probe")))))
    vs = tls.get("versions") or {}
    old = [vs.get("TLSv1.1"), vs.get("TLSv1.0")]
    probes = {p.get("id"): p for p in tls.get("probes") or []}
    rsa = probes.get("rsa-kex", {}).get("result", "")
    rows += [
        _row(t("evidence.hrr"), t("evidence.hrr_needed") if neg.get("hrr") else t("evidence.hrr_not_needed"),
             neg.get("probe", "modern"), True),
        _row(t("evidence.tls12"), _result(vs.get("TLSv1.2")), "tls12", True),
        _row(t("evidence.tls_old"), _result("accepted" if "accepted" in old else "rejected" if old == ["rejected"] * 2
                                            else ""), "legacy", True),
        _row(t("evidence.static_rsa"), _result(rsa), "rsa-kex", True),
        _row(t("evidence.fallback"), {"accepted": t("evidence.fallback_connects"),
                                      "rejected": t("evidence.fallback_refused"),
                                      "refused": t("evidence.fallback_refused")}.get(fb.get("result"), _result("")),
             fb.get("via", "classical-13")),
    ]
    out = [{"key": "key_exchange", "title": t("evidence.key_exchange"), "verdict": _v("key_exchange", kx(a, fs)),
            "rows": rows}]
    au = tls.get("authentication") or {}
    leaf = view.leaf_certificate(fs) or {}
    val = tls.get("validation") or {}
    cert = [leaf.get("key", {}).get("name") or (au.get("negotiated") or {}).get("leaf_key", ""),
            (au.get("negotiated") or {}).get("scheme", "")]
    if leaf.get("self_signed"):
        cert.append(t("evidence.self_signed"))
    elif val.get("pki") in ("public", "private"):
        cert.append(t(f"evidence.{val['pki']}_ca"))
    if leaf:
        cert.append(t("evidence.expired") if leaf.get("expired") else t("evidence.expires", days=leaf.get("days_left")))
    ml = (au.get("mldsa") or {}).get("result")
    out.append({"key": "authentication", "title": t("evidence.authentication"),
                "verdict": _v("authentication", auth(a, fs)),
                "rows": [_row(t("evidence.certificate"), ", ".join(c for c in cert if c) or _result(""), "modern"),
                         _row(t("evidence.mldsa"), {"rejected": t("evidence.mldsa_no"),
                                                    "accepted": t("evidence.mldsa_yes")}.get(ml, _result("")),
                              (au.get("mldsa") or {}).get("probe", "mldsa"))]})
    addrs = address_rows(a)
    if len(addrs) > 1:
        out.append({"key": "addresses", "title": t("evidence.addresses"), "verdict": None, "rows": [],
                    "cells": addrs})
    return out


def _ssh_evidence(a: Asset, ssh: dict[str, Any], fs: list[Finding]) -> list[dict[str, Any]]:
    from kvant.classify import is_pq

    neg, fb, x = ssh.get("negotiated") or {}, ssh.get("fallback") or {}, ssh.get("exchange") or {}
    offered = (ssh.get("offered") or {}).get("kex") or []
    rows = [
        _row(t("evidence.negotiated"), ", ".join(p for p in (neg.get("kex", ""), t("evidence.offer_ssh")) if p), "kexinit"),
        _row(t("evidence.preferred"), (ssh.get("preferred") or {}).get("kex", "") or (offered[0] if offered else ""),
             "kexinit"),
        _row(t("evidence.kex"), "  ".join("+" + g for g in offered if is_pq(g)) or t("evidence.none"), "kexinit"),
        _row(t("evidence.fallback"), {"accepted": t("evidence.fallback_connects"),
                                      "refused": t("evidence.fallback_refused"),
                                      "rejected": t("evidence.fallback_refused")}.get(fb.get("result"), _result("")),
             "classical"),
    ]
    key = (x.get("host_key") or {}).get("type") or neg.get("hostkey", "")
    return [{"key": "key_exchange", "title": t("evidence.key_exchange"), "verdict": _v("key_exchange", kx(a, fs)),
             "rows": rows},
            {"key": "authentication", "title": t("evidence.authentication"), "verdict": _v("authentication", auth(a, fs)),
             "rows": [_row(t("evidence.host_key"), ", ".join(p for p in (key, x.get("signature", "")) if p)
                           or _result(""), "exchange")]}]


def evidence(a: Asset, fs: list[Finding]) -> list[dict[str, Any]]:
    """The evidence block of a service: groups of (label, value, probe id) rows."""
    if a.details.get("tls"):
        return _tls_evidence(a, a.details["tls"], fs)
    if a.details.get("ssh"):
        return _ssh_evidence(a, a.details["ssh"], fs)
    rows = [_row(datastore.load("scoring.yaml")["dimensions"].get(f.dimension, {}).get("name", f.dimension).lower(),
                 f.title, f.evidence[0].kind if f.evidence else "") for f in fs if f.status == COUNTED][:6]
    return [{"key": "key_exchange", "title": t("evidence.key_exchange"), "verdict": _v("key_exchange", kx(a, fs)),
             "rows": rows}] if rows else []


def evidence_lines(a: Asset, fs: list[Finding]) -> list[dict[str, str]]:
    """The evidence block flattened for the JSON: one entry per line, with its probe id."""
    out = []
    for g in evidence(a, fs):
        if g["verdict"]:
            ids = [x.strip() for r in g["rows"] for x in r["probe"].split(",") if x.strip()]
            out.append({"line": g["title"], "value": g["verdict"]["label"], "probe": ", ".join(dict.fromkeys(ids))})
        out += [{"line": f"{g['title']}: {r['label']}", "value": r["value"], "probe": r["probe"]} for r in g["rows"]]
        out += [{"line": f"{g['title']}: {c['address']}", "value": c["verdict"]["label"], "probe": c["probe"]}
                for c in g.get("cells", [])]
    return out


# ---------------------------------------------------------------- services
def by_asset(r: ScanResult) -> dict[str, list[Finding]]:
    out: dict[str, list[Finding]] = {}
    for f in r.findings:
        out.setdefault(f.asset_id, []).append(f)
    return out


def service(a: Asset, fs: list[Finding]) -> dict[str, Any]:
    tls = a.details.get("tls") or {}
    k = tls.get("key_exchange") or {}
    neg, _ = view.key_exchange(a, fs)
    fb = (k.get("fallback") or (a.details.get("ssh") or {}).get("fallback") or {}).get("result")
    addrs = address_rows(a)
    return {
        "id": a.id, "name": a.name, "score": (a.score or {}).get("score"),
        "verdict": _v("key_exchange", kx(a, fs)), "auth": _v("authentication", auth(a, fs)),
        "negotiated": neg or _result(""),
        "preferred": (k.get("preferred") or {}).get("group") or ((a.details.get("ssh") or {}).get("preferred") or {})
        .get("kex") or "",
        "fallback": t("fallback.connects") if fb == "accepted" else t("fallback.refused") if fb in ("rejected", "refused")
        else t("fallback.unknown"),
        "addresses": t("addresses.count", n=sum(1 for x in addrs if S.is_pq(x["verdict"]["id"])), m=len(addrs))
        if len(addrs) > 1 else "",
        "address_rows": addrs, "evidence": evidence(a, fs),
    }


def services(r: ScanResult) -> list[dict[str, Any]]:
    """One row per network service that was checked, worst verdict first."""
    by = by_asset(r)
    checked, _ = view.split_checked(r)
    rows = [service(a, by.get(a.id, [])) for a in checked if a.type in view.NETWORK]
    return sorted(rows, key=lambda s: (S.rank(s["verdict"]["id"]), s["score"] if s["score"] is not None else 101,
                                       s["name"]))


def scan_line(r: ScanResult) -> list[str]:
    """Target, services, addresses, probes, time: the parts of the Scan section."""
    ts = list(r.targets) or ([r.scope_file] if r.scope_file else [])
    svc = services(r)
    addrs = {x["address"] for s in svc for x in s["address_rows"]} | \
            {a.tags.get("address") for a in r.assets if a.type in view.NETWORK and a.tags.get("address")}
    n, probes = len(svc), view.handshakes(r)
    out = [ts[0] if len(ts) == 1 else t("scan.more", first=ts[0], n=len(ts) - 1)] if ts else []
    out.append(t("scan.service") if n == 1 else t("scan.services", n=n))
    out.append(t("scan.address") if len(addrs) == 1 else t("scan.addresses", n=len(addrs)))
    out.append(t("scan.probes", n=probes))
    if view.elapsed(r):
        out.append(view.elapsed(r))
    return out


# ---------------------------------------------------------------- domain, code, not probed
def domain(r: ScanResult) -> list[dict[str, Any]]:
    """DNSSEC, CAA and MTA-STS for each domain that was looked up."""
    by = by_asset(r)
    out = []
    for a in r.assets:
        if a.type != "domain":
            continue
        dns = a.details.get("dns")
        keys = a.details.get("dnssec") or []
        fs = [f for f in by.get(a.id, []) if any(e.kind == "dnssec" for e in f.evidence)]
        sev = min((view.severity(f) for f in fs), key=_sev_rank, default="")
        if keys:
            sec = ", ".join(dict.fromkeys(f.classification.algorithm for f in fs)) or t("result.accepted")
        else:
            sec = t("domain.unsigned") if dns is not None else t("domain.not_looked_up")
        rows = [{"label": t("domain.dnssec"), "value": sec,
                 "severity": _v("severity", sev) if sev in S.table()["severity"] else None}]
        if dns is not None:
            sts = dns.get("mta_sts") or {}
            rows.append({"label": t("domain.caa"), "value": ", ".join(dns.get("caa") or []) or t("domain.no_record"),
                         "severity": None})
            rows.append({"label": t("domain.mta_sts"), "severity": None,
                         "value": t("domain.mode", mode=sts["mode"]) if sts.get("mode") else
                         t("result.accepted") if sts.get("record") else t("domain.no_record")})
        out.append({"name": a.name, "rows": rows})
    return out


def _sev_rank(s: str) -> int:
    order = [*S.table()["severity"], "pass"]
    return order.index(s) if s in order else len(order)


def code(r: ScanResult) -> list[dict[str, Any]]:
    """Counted findings outside the network: one row per place in a file."""
    names = {a.id: a for a in r.assets}
    rows = []
    for f in r.findings:
        a = names.get(f.asset_id)
        if a is None or a.type in view.NETWORK or a.type in ("domain", "third-party"):
            continue
        sev = view.severity(f)
        if sev not in S.table()["severity"]:
            continue
        where = f.evidence[0].location if f.evidence else a.name
        rows.append({"severity": _v("severity", sev), "where": where, "title": f.title, "id": f.rule_id})
    return sorted(rows, key=lambda x: (_sev_rank(x["severity"]["id"]), x["where"]))


def not_probed(r: ScanResult) -> list[str]:
    """What the scan left out, and the option that turns it on. No setting names."""
    out = []
    scope = r.settings.get("scope") or {}
    for a in r.assets:
        if a.type == "third-party" and not a.tags.get("observed"):
            out.append(t("not_probed.third_party", name=a.name))
    _, skipped = view.split_checked(r)
    for a, reason in skipped:
        if a.type != "third-party":
            out.append(t("not_probed.unreachable", name=a.name, reason=reason))
    out += [t("not_probed.out_of_scope", name=x.get("target", "")) for x in r.refused]
    net = [a for a in r.assets if a.type in view.NETWORK and a.details.get("tls")]
    if net and not any((a.details["tls"] or {}).get("full") for a in net):
        out.append(t("not_probed.full"))
        if any(len(address_rows(a)) > 1 for a in net):
            out.append(t("not_probed.address_fallback"))
    if scope.get("domains") and not scope.get("discover"):
        out.append(t("not_probed.discover"))
    return list(dict.fromkeys(out))


# ---------------------------------------------------------------- clients, addresses, certificates
def clients(r: ScanResult) -> dict[str, Any]:
    """What each documented client offer gets on each service."""
    spec = datastore.load("clients.yaml")["tls"]
    cols = [{"id": cid, "name": e.get("short") or e["name"]} for cid, e in spec.items() if e.get("matrix")]
    by = by_asset(r)
    rows = []
    for a in r.assets:
        tls = a.details.get("tls") or {}
        got = {c["client"]: c for c in tls.get("clients") or []}
        if not got:
            continue
        supports = bool((tls.get("key_exchange") or {}).get("pq_groups"))
        base = kx(a, by.get(a.id, []))
        # addresses that disagree: a client gets what the address it reaches gives, so the worst one counts
        split = len({x["verdict"]["id"] for x in address_rows(a)}) > 1
        cells = []
        for c in cols:
            g = got.get(c["id"])
            if not g or g.get("result") != "connects":
                cells.append({"value": t("clients.fails") if g else _result(""), "colour": "grey"})
                continue
            vid = "pq-negotiated" if g.get("pq") else "pq-unused" if supports else \
                "classical-only" if base == "classical-only" else "not-determined"
            value = g.get("group") or _version(g.get("version", ""))
            if split:
                vid, value = base, t("clients.split", group=value)
            cells.append({"value": value, "colour": S.colour("key_exchange", vid)})
        rows.append({"id": a.id, "name": a.name, "cells": cells})
    order = {s["id"]: i for i, s in enumerate(services(r))}
    rows.sort(key=lambda x: order.get(x["id"], len(order)))
    return {"columns": cols, "rows": rows}


def addresses(r: ScanResult) -> list[dict[str, Any]]:
    """Each address with its worst verdict and the services on it."""
    out: dict[str, dict[str, Any]] = {}
    for s in services(r):
        rows = s["address_rows"]
        if not rows:
            a = r.asset(s["id"])
            addr = (a.tags.get("address") if a else "") or s["name"].rsplit(":", 1)[0]
            rows = [{"address": addr, "verdict": s["verdict"]}]
        for x in rows:
            e = out.setdefault(x["address"], {"address": x["address"], "verdict": x["verdict"], "services": []})
            if S.rank(x["verdict"]["id"]) < S.rank(e["verdict"]["id"]):
                e["verdict"] = x["verdict"]
            e["services"].append(s["name"])
    return sorted(out.values(), key=lambda e: (S.rank(e["verdict"]["id"]), e["address"]))


def certificates(r: ScanResult) -> list[dict[str, Any]]:
    """Each leaf certificate once, with the services that present it."""
    by = by_asset(r)
    out: dict[str, dict[str, Any]] = {}
    for a in r.assets:
        leaf = view.leaf_certificate(by.get(a.id, []))
        if not leaf:
            continue
        e = out.setdefault(leaf["sha256"], {
            "subject": leaf.get("subject", ""), "issuer": leaf.get("issuer", ""),
            "key": leaf.get("key", {}).get("name", ""), "signature": leaf.get("signature", {}).get("name", ""),
            "expires": str(leaf.get("not_after", ""))[:10], "days": leaf.get("days_left"),
            "expired": bool(leaf.get("expired")), "services": []})
        e["services"].append({"id": a.id, "name": a.name})
    return sorted(out.values(), key=lambda e: (e["days"] if e["days"] is not None else 10 ** 6, e["subject"]))


# ---------------------------------------------------------------- readiness, deadlines, findings
def readiness(r: ScanResult) -> dict[str, Any]:
    """The score on its scale, the requirements met, each subscore and each standard."""
    from kvant import scoring

    o = r.summary.get("overall") or {}
    score, mx = o.get("score"), int(o.get("max") or scoring.top())
    text = t("readiness.none") if score is None else t("readiness.plain", score=_n(score), max=mx)

    def rows(key: str) -> list[dict[str, Any]]:
        return [{"id": k, "name": e.get("name", k), "score": e["score"], "pct": round(100 * e["score"] / mx),
                 "met": e.get("met", 0), "part": e.get("part", 0), "total": e.get("total", 0),
                 "fact": t("readiness.requirements", n=e.get("met", 0), m=e.get("total", 0), p=e.get("part", 0))}
                for k, e in (o.get(key) or {}).items() if e.get("score") is not None]

    return {"score": score, "max": mx, "pct": None if score is None else round(100 * score / mx),
            "high": int(o.get("critical") or 0), "text": text, "grade": view.grade(score),
            "scored": o.get("scored"), "assets": o.get("assets"), "met": o.get("met", 0), "part": o.get("part", 0),
            "total": o.get("total", 0),
            "subscores": rows("dimensions"), "standards": rows("standards")}


def _n(v: float | None) -> str:
    return "-" if v is None else f"{v:.0f}"


def deadlines(r: ScanResult) -> list[dict[str, Any]]:
    """One row per standard: its date, the days left or 'passed', and the services it touches."""
    out = []
    for d in view.deadline_rows(r):
        when = t("deadlines.passed") if d["status"] == "passed" else t("deadlines.no_date") if not d["date"] \
            else t("deadlines.days", n=d["days_left"])
        out.append({"id": d["standard"], "name": d["name"], "date": d["date"] or "", "when": when,
                    "passed": d["status"] == "passed", "days": d.get("days_left"), "services": d["all_assets"],
                    "text": d.get("text", "")})
    return out


def _plain(s: str) -> str:
    """A text without its asides in brackets."""
    return re.sub(r"\s*\([^)]*\)", "", str(s or "")).strip()


def _sentence(s: str) -> str:
    """The first sentence of a text."""
    s = " ".join(str(s or "").split())
    for i, ch in enumerate(s):
        if ch == "." and (i + 1 == len(s) or s[i + 1] == " ") and not s[max(0, i - 3):i].lower().endswith(("e.g", "i.e")):
            return s[:i + 1]
    return s


def findings(r: ScanResult, info: bool = False) -> list[dict[str, Any]]:
    """One row per finding ID that counts: severity, ID, title; what was seen; why it matters."""
    c = view.checks(r)
    rows = []
    for x in c["failed"] + (c["notes"] if info else []):
        sev = x["sev"] if x["sev"] in S.table()["severity"] else "info"
        n = len(x["assets"])
        first = x["assets"][0] if x["assets"] else {"what": "", "asset": ""}
        what = _plain(first["what"])
        if what.lower().startswith(x["title"].lower()):
            what = what[len(x["title"]):].lstrip(" :,")  # the title is on the line above
        where = first["asset"] if n == 1 else t("findings.services", n=n)
        rows.append({"id": x["id"], "severity": _v("severity", sev), "title": x["title"],
                     "seen": f"{where}: {what}" if what else where, "why": _plain(_sentence(x["why"])),
                     "services": x["assets"], "category": x["category_name"]})
    return rows


def severity_counts(r: ScanResult) -> list[dict[str, Any]]:
    rows = findings(r, info=True)
    return [{**_v("severity", s), "n": sum(1 for x in rows if x["severity"]["id"] == s)} for s in S.table()["severity"]]


def kx_counts(r: ScanResult) -> list[dict[str, Any]]:
    """Services by key exchange verdict, best first; verdicts with none are left out."""
    svc = services(r)
    order = sorted(S.table()["key_exchange"]["verdicts"], key=S.rank, reverse=True)
    return [{**_v("key_exchange", v), "n": n} for v in order if (n := sum(1 for s in svc if s["verdict"]["id"] == v))]


def hndl(r: ScanResult) -> dict[str, Any]:
    """The harvest-now-decrypt-later level and the services that expose recorded traffic."""
    h = r.summary.get("hndl") or {}
    svc = [s for s in services(r) if not S.is_pq(s["verdict"]["id"]) and s["verdict"]["id"] != "not-determined"]
    return {"level": S.table()["hndl"]["levels"].get(h.get("level", "none"), "none"),
            "services": [s["name"] for s in svc]}


def scan(r: ScanResult, info: bool = False) -> dict[str, Any]:
    """Everything a surface prints, in section order."""
    from kvant import summary

    return {"scan": scan_line(r), "services": services(r), "domain": domain(r), "code": code(r),
            "not_probed": not_probed(r), "clients": clients(r), "readiness": readiness(r),
            "deadlines": deadlines(r), "findings": findings(r, info), "summary": summary.sentences(r),
            "addresses": addresses(r), "kx": kx_counts(r), "severity": severity_counts(r), "hndl": hndl(r)}
