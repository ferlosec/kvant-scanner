"""Configuration and infrastructure-as-code scanning, driven by
data/config_rules.yaml."""

from __future__ import annotations

import fnmatch
import functools
import re
from pathlib import Path
from typing import Any

from kvant import datastore
from kvant.classify import analyse, is_pq
from kvant.code import context as ctxmod
from kvant.code.walk import iter_files, read_text, sanitise_line
from kvant.findings import from_classification, from_name
from kvant.model import COUNTED, HYBRID, INFORMATIONAL, Classification, Context, Evidence, Finding, worst

ALIASES = re.compile(r"^(?:HIGH|MEDIUM|LOW|DEFAULT|ALL|COMPLEMENTOFDEFAULT|COMPLEMENTOFALL|SECLEVEL=\d|@SECLEVEL=\d|"
                     r"@STRENGTH|kEECDH|kEDH|kRSA|aRSA|aECDSA|EECDH|EDH|ECDHE|DHE|FIPS|SUITEB\d*|eNULL|aNULL)$", re.I)
PROTO_ORDER = ["SSLv2", "SSLv3", "TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3"]


@functools.cache
def rules() -> list[tuple[dict, re.Pattern, re.Pattern | None]]:
    out = []
    for r in datastore.load("config_rules.yaml")["rules"]:
        req = re.compile(r["requires"], re.I | re.M) if r.get("requires") else None
        out.append((r, re.compile(r["match"], re.I), req))
    return out


def _file_matches(rel: str, patterns: list[str]) -> bool:
    name = rel.rsplit("/", 1)[-1]
    return any(fnmatch.fnmatch(name, p) or fnmatch.fnmatch(rel, p) or fnmatch.fnmatch("/" + rel, "*/" + p.lstrip("*/"))
               for p in patterns)


def _norm_proto(tok: str) -> str:
    t = tok.strip().strip("'\"").lower().replace("_", ".")
    m = re.match(r"^(?:tlsv?|tls)\s*1(?:\.(\d))?$", t)
    if m:
        return f"TLSv1.{m.group(1) or '0'}"
    if t in ("sslv2", "ssl2", "sslv2.0"):
        return "SSLv2"
    if t in ("sslv3", "ssl3", "sslv3.0"):
        return "SSLv3"
    m = re.match(r"^tls1\.?([0-3])$", t)
    if m:
        return f"TLSv1.{m.group(1)}"
    return tok.strip()


def _split(value: str, rule: dict) -> list[str]:
    pat = rule.get("split") or r"[:,\s]+"
    return [t for t in re.split(pat, value.strip()) if t]


def evaluate(rule: dict, value: str) -> tuple[Classification | None, list[tuple[str, Classification]], str]:
    """Return (overall classification, per-item classifications, note)."""
    kind = rule["kind"]
    role = rule["role"]
    value = value.strip().rstrip(";").strip("'\"")
    if rule.get("map"):
        value = rule["map"].get(value, value)
    if rule.get("map_value"):
        value = rule["map_value"]
    if rule.get("map_value_table"):
        value = rule["map_value_table"].get(value.lower(), value)
    if rule.get("value_regex"):
        m = re.match(rule["value_regex"], value)
        value = m.group("v") if m else value
    if rule.get("value_template"):
        value = rule["value_template"].format(value=value)
    note = ""
    if kind == "single":
        return analyse(value, role).classification, [], note
    if kind in ("protocols",):
        enabled, removed = [], []
        toks = _split(value, rule)
        all_mode = any(t.lower() in ("all", "+all") for t in toks)
        for t in toks:
            neg = t.startswith(("!", "-")) or t.lower().startswith("no")
            p = _norm_proto(t.lstrip("!+-"))
            if p.lower() in ("all",):
                continue
            (removed if neg else enabled).append(p)
        if all_mode:
            enabled = [p for p in PROTO_ORDER if p not in removed and p != "SSLv2"]
            note = "'all' expanded to SSLv3..TLSv1.3 minus removed versions (SSLv2 is not built into current OpenSSL)"
        items = [(p, analyse(p, "protocol").classification) for p in enabled if p in PROTO_ORDER]
        if not items:
            return None, [], "no protocol versions recognised"
        v = worst(c.verdict for _, c in items)
        dec = next(c for _, c in items if c.verdict == v)
        return Classification(algorithm=", ".join(p for p, _ in items), verdict=v, reason=dec.reason, rule=dec.rule,
                              sources=dec.sources, params={"enabled": [p for p, _ in items]}), items, note
    if kind == "min_protocol":
        toks = _split(value, rule)
        p = _norm_proto(toks[0]) if toks else value
        if p not in PROTO_ORDER:
            p = rule.get("map", {}).get(p, p)
        c = analyse(p, "protocol").classification
        c.params["minimum"] = p
        return c, [], f"minimum version {p}: every later version is also enabled"
    if kind in ("groups", "kex"):
        toks = [t.lstrip("+^?*") for t in _split(value, rule) if not t.startswith(("-", "!"))]
        items = [(t, analyse(t, "kex").classification) for t in toks]
        items = [(t, c) for t, c in items if c.rule != "tokens:none"]
        if not items:
            return None, [], "no key exchange algorithms recognised"
        first = items[0][1]
        weak = [c for _, c in items if c.verdict == "weak"]
        if weak:
            return weak[0], items, "list includes a broken group"
        if first.verdict in (HYBRID, "safe"):
            return first, items, f"first listed: {items[0][0]}"
        pq = [t for t, _ in items if is_pq(t)]
        if pq:
            c = Classification(algorithm=items[0][1].algorithm, verdict=first.verdict,
                               reason=f"{pq[0]} is listed but not first; servers and clients that follow this order "
                                      f"negotiate {items[0][0]} first.", rule="config:pq-not-first",
                               sources=first.sources)
            return c, items, ""
        return first, items, f"no post-quantum group listed; first listed: {items[0][0]}"
    if kind in ("ciphers", "hostkeys", "macs"):
        toks = _split(value, rule)
        items, aliases = [], []
        for t in toks:
            if t.startswith(("!", "-")):
                continue
            t2 = t.lstrip("+^")
            if ALIASES.match(t2):
                aliases.append(t2)
                continue
            c = analyse(t2, role).classification
            if c.rule == "tokens:none":
                continue
            items.append((t2, c))
        if aliases:
            note = f"cipher string aliases not expanded: {', '.join(aliases[:6])}"
        if not items:
            return None, [], note or "no algorithms recognised"
        v = worst(c.verdict for _, c in items)
        dec = next((t, c) for t, c in items if c.verdict == v)
        out = Classification(algorithm=dec[1].algorithm, verdict=v, reason=dec[1].reason, rule=dec[1].rule,
                             sources=dec[1].sources, params={"items": [t for t, _ in items][:40]})
        return out, items, note
    if kind == "elb_policy":
        cl = datastore.load("cloud.yaml")
        pol = cl["elb_policies"].get(value)
        info: dict[str, Any] = dict(pol) if pol else {}
        how = "AWS policy table" if pol else "policy name"
        if not pol:
            for p in cl["elb_name_patterns"]:
                if re.search(p["match"], value):
                    for k in ("pq", "min", "max"):
                        if k in p and k not in info:
                            info[k] = p[k]
        if info.get("pq"):
            c = Classification(algorithm=f"{value} (X25519MLKEM768 on TLS 1.3)", verdict=HYBRID,
                               reason="Post-quantum key exchange, combined with a classical curve, on TLS 1.3 connections.",
                               rule=f"cloud:elb:{value}", sources=["aws-elb-policies"], params=info)
        else:
            c = Classification(algorithm=f"{value} (classical key exchange)", verdict="vulnerable",
                               reason="Policy offers classical key exchange only.", rule=f"cloud:elb:{value}",
                               sources=["aws-elb-policies"], params=info)
        items = []
        if info.get("min") in ("TLSv1.0", "TLSv1.1"):
            items.append((info["min"], analyse(info["min"], "protocol").classification))
        return c, items, f"from {how}"
    if kind == "gcp_profile":
        prof = datastore.load("cloud.yaml")["gcp_profiles"].get(value.upper(), {})
        w = prof.get("weakest_cipher", "unknown")
        if w == "unknown":
            return Classification(algorithm=f"GCP profile {value}", verdict="unknown",
                                  reason=prof.get("note", "Profile contents not evaluated."),
                                  rule="cloud:gcp-profile", sources=["gcp-ssl-policies"]), [], ""
        c = analyse(w, "cipher").classification
        c.reason = f"Profile {value} allows {w}. {prof.get('note', '')}".strip()
        return c, [], ""
    return None, [], f"unknown rule kind {kind}"


def _wireguard(text: str) -> Classification:
    has_psk = bool(re.search(r"^\s*PresharedKey\s*=", text, re.M | re.I))
    if has_psk:
        return Classification(algorithm="X25519 + pre-shared key", verdict=HYBRID,
                              reason="WireGuard's optional pre-shared key is mixed into the handshake and protects "
                                     "session keys if X25519 is broken, provided the key is distributed securely.",
                              rule="config:wireguard-psk", sources=["wireguard-protocol"])
    c = analyse("X25519", "kex").classification
    c.reason = "WireGuard uses X25519 key exchange; no PresharedKey is set for any peer in this file."
    return c


def scan(root: Path, asset, max_files: int = 200_000) -> tuple[list[Finding], int]:
    root = root.resolve()
    findings: list[Finding] = []
    n = 0
    for p in iter_files(root, max_files=max_files):
        rel = p.relative_to(root).as_posix() if root.is_dir() else p.name
        cands = [(r, rx, req) for r, rx, req in rules() if _file_matches(rel, r["files"])]
        if not cands:
            continue
        text = read_text(p)
        if text is None:
            continue
        n += 1
        lines = text.splitlines()
        env, env_reason = ctxmod.environment(rel)
        for r, rx, req in cands:
            if req is not None and not req.search(text):
                continue
            for i, line in enumerate(lines):
                if line.lstrip().startswith(("#", ";", "//")):
                    continue
                m = rx.search(line)
                if not m:
                    continue
                if r["kind"] == "wireguard":
                    c, items, note = _wireguard(text), [], ""
                else:
                    c, items, note = evaluate(r, m.group("value"))
                if c is None:
                    continue
                ctx = Context(use="security", environment=env, exposure="unknown",
                              reasons=[env_reason, "configuration of a cryptographic setting"])
                data = {"rule": f"config:{r['id']}", "setting": m.group(0).strip()[:300],
                        "software": r.get("software", "")}
                if items:
                    data["items"] = {t: c2.verdict for t, c2 in items}
                if note:
                    data["note"] = note
                ev = Evidence(kind="config", location=f"{rel}:{i + 1}", data=data, excerpt=sanitise_line(line))
                status = INFORMATIONAL if env in ("test", "example", "vendored") else COUNTED
                title = f"{r['id']}: {c.algorithm}"[:160]
                c.sources = sorted(set(c.sources) | set(datastore.entry_sources(r)))
                findings.append(from_classification(asset.id, title, r["dimension"], c, [ev], ctx, status=status,
                                                    agility="config"))
                for t, c2 in items:
                    if c2.verdict == "weak" and c.verdict != "weak" and r["kind"] != "protocols":
                        findings.append(from_classification(
                            asset.id, f"{r['id']}: {t} enabled", r["dimension"], c2,
                            [Evidence(kind="config", location=f"{rel}:{i + 1}", data=data,
                                      excerpt=sanitise_line(line))], ctx, status=status, agility="config"))
                if r["kind"] == "wireguard":
                    break
    return findings, n


def software_hits(findings: list[Finding]) -> set[str]:
    return {f.evidence[0].data.get("software", "") for f in findings if f.evidence and f.evidence[0].kind == "config"}


__all__ = ["scan", "evaluate", "from_name"]
