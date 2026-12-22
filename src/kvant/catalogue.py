"""Finding catalogue: stable IDs with what a finding means, why it matters and what to do (data/findings.yaml).

Network probes set their catalogue ID when they create a finding. For the rest, `rule_for`
derives it from the asset type, evidence kind, dimension and verdict.
"""

from __future__ import annotations

import functools
from typing import Any

from kvant import datastore
from kvant.model import Asset, Finding, ScanResult

CHECKS = {
    "pq-supported-not-negotiated": "KVANT-TLS-KX-PQ-NOT-NEGOTIATED", "pq-not-preferred": "KVANT-TLS-KX-PQ-NOT-NEGOTIATED",
    "tls13-missing": "KVANT-TLS-NO-TLS13", "hsts-missing": "KVANT-HTTP-HSTS", "hsts-short": "KVANT-HTTP-HSTS",
    "ocsp-not-stapled": "KVANT-TLS-OCSP", "cert-expired": "KVANT-TLS-CERT-EXPIRY", "cert-expiring": "KVANT-TLS-CERT-EXPIRY",
    "cert-long-lifetime": "KVANT-TLS-CERT-EXPIRY", "cert-self-signed": "KVANT-TLS-CERT-PRIVATE",
    "suite-order-client": "KVANT-TLS-CIPHER-BROKEN", "ssh-no-strict-kex": "KVANT-SSH-STRICT-KEX",
    "ike-weak-accepted": "KVANT-IKE-LEGACY", "ike-no-mlkem": "KVANT-IKE-KX-CLASSICAL", "scan-incomplete": "KVANT-COVERAGE",
    "pq-enforced": "KVANT-TLS-KX-PQ-ENFORCED", "classical-fallback": "KVANT-TLS-KX-CLASSICAL-FALLBACK",
    "pq-needs-retry": "KVANT-TLS-KX-HRR", "large-hello": "KVANT-TLS-LARGE-HELLO",
    "backends-inconsistent": "KVANT-TLS-BACKENDS-INCONSISTENT", "chain-invalid": "KVANT-TLS-CHAIN-INVALID",
    "chain-private": "KVANT-TLS-CERT-PRIVATE", "mldsa-available": "KVANT-TLS-MLDSA-AVAILABLE",
    "ech-advertised": "KVANT-TLS-ECH", "quic-kx": "KVANT-QUIC-KX", "http3-advertised": "KVANT-QUIC-KX",
    "ssh-classical-fallback": "KVANT-SSH-KX-FALLBACK",
    "plaintext-accepted": "KVANT-SVC-PLAINTEXT", "tls-not-offered": "KVANT-SVC-NO-TLS", "tls-required": "KVANT-SVC-TLS-REQUIRED",
}
SAFE = ("safe", "hybrid")


@functools.cache
def entries() -> dict[str, dict[str, Any]]:
    return datastore.load("findings.yaml")["findings"]


def get(rule_id: str) -> dict[str, Any] | None:
    return entries().get(rule_id.upper())


def _by_verdict(f: Finding, weak: str, vulnerable: str, safe: str) -> str:
    if f.verdict == "weak":
        return weak
    return safe if f.verdict in SAFE else vulnerable


def rule_for(f: Finding, a: Asset | None) -> str:
    rule = f.classification.rule
    if rule.startswith("checks:"):
        return CHECKS.get(rule[7:], "KVANT-OTHER")
    kinds = {e.kind for e in f.evidence}
    atype = a.type if a else ""
    if "dnssec" in kinds:
        return _by_verdict(f, "KVANT-DNSSEC-BROKEN", "KVANT-DNSSEC-CLASSICAL", "KVANT-DNSSEC-PQ")
    if "identity" in kinds:
        return _by_verdict(f, "KVANT-IDP-KEY-BROKEN", "KVANT-IDP-KEY-CLASSICAL", "KVANT-IDP-KEY-PQ")
    if rule.startswith("deps:"):
        return "KVANT-DEP-PQ" if f.verdict in SAFE else "KVANT-DEP-NO-PQ"
    if "binary" in kinds or f.best_effort:
        return "KVANT-BIN-CRYPTO"
    if "cloud" in kinds or rule.startswith("cloud:"):
        return "KVANT-CLOUD-PQ" if f.verdict in SAFE else "KVANT-CLOUD-CLASSICAL"
    if "config" in kinds:
        return _by_verdict(f, "KVANT-CONFIG-BROKEN", "KVANT-CONFIG-CLASSICAL", "KVANT-CONFIG-PQ")
    if "file" in kinds and any("language" in e.data for e in f.evidence):
        return _by_verdict(f, "KVANT-CODE-BROKEN", "KVANT-CODE-CLASSICAL", "KVANT-CODE-PQ")
    if atype not in ("tls-endpoint", "ssh-endpoint", "ike-endpoint") and kinds & {"file", "certificate"}:
        return _by_verdict(f, "KVANT-KEY-BROKEN", "KVANT-KEY-CLASSICAL", "KVANT-CODE-PQ")
    if atype == "ssh-endpoint":
        if f.dimension == "key_exchange":
            return "KVANT-SSH-KX-PQ" if f.verdict in SAFE else "KVANT-SSH-KX-CLASSICAL"
        if f.verdict == "weak":
            return "KVANT-SSH-BROKEN"
        return "KVANT-SSH-HOSTKEY-CLASSICAL" if f.dimension == "authentication" else "KVANT-OTHER"
    if atype == "ike-endpoint":
        return "KVANT-IKE-PQ" if f.verdict in SAFE else "KVANT-IKE-KX-CLASSICAL"
    if f.dimension == "key_exchange":
        if "RSA key transport" in f.title:
            return "KVANT-TLS-RSA-KEX"
        return {"hybrid": "KVANT-TLS-KX-PQ-COMBINED", "safe": "KVANT-TLS-KX-PQ", "unknown": "KVANT-TLS-KX-UNKNOWN"}.get(
            f.verdict, "KVANT-TLS-KX-CLASSICAL")
    if f.dimension in ("authentication", "certificate_chain"):
        leaf = not any("chain[" in e.location and "leaf" not in e.location for e in f.evidence)
        if f.verdict == "weak":
            return "KVANT-TLS-CERT-BROKEN"
        if f.verdict in SAFE:
            return "KVANT-TLS-CERT-PQ"
        return "KVANT-TLS-CERT-CLASSICAL" if leaf else "KVANT-TLS-CHAIN-CLASSICAL"
    if f.dimension == "protocol_hygiene":
        t = f.title
        if "TLSv1.3" in t:
            return "KVANT-TLS-TLS13"
        if "TLSv1.2" in t:
            return "KVANT-TLS-TLS12"
        if any(x in t for x in ("TLSv1.0", "TLSv1.1", "SSL")):
            return "KVANT-TLS-LEGACY"
        return "KVANT-OTHER"
    if f.dimension == "symmetric_hash":
        if f.verdict == "weak":
            return "KVANT-TLS-CIPHER-BROKEN"
        return "KVANT-TLS-SYMMETRIC-128" if "128" in f.classification.algorithm else "KVANT-TLS-CIPHER"
    return "KVANT-OTHER"


def apply(result: ScanResult) -> None:
    """Give every finding its catalogue ID and the reason it matters."""
    assets = {a.id: a for a in result.assets}
    for f in result.findings:
        if not f.rule_id:
            f.rule_id = rule_for(f, assets.get(f.asset_id))
        e = get(f.rule_id) or get("KVANT-OTHER")
        f.why = e["why"]


def touches(rule_id: str) -> list[dict[str, Any]]:
    """Standards requirements a typical finding with this ID falls under, from the entry's example."""
    from kvant import standards
    from kvant.model import Classification, Finding

    e = get(rule_id) or {}
    ex = e.get("example")
    if not ex:
        return []
    f = Finding(asset_id="", title=e.get("title", ""), dimension=ex["dimension"], evidence=[],
                classification=Classification(algorithm=ex["algorithm"], verdict=ex["verdict"], reason="", rule=""))
    stds, reqs = standards.catalogue()
    out = []
    for r in reqs:
        if r.get("asset_types") or r.get("exposure"):
            continue  # depends on where the finding is, which an ID alone does not say
        if standards.matches(r, f, None):
            out.append({"standard": stds[r["standard"]]["name"], "control": r.get("control", ""), "text": r["text"],
                        "date": str(r["date"]) if r.get("date") else "", "informational": bool(r.get("informational"))})
    return sorted(out, key=lambda x: (x["standard"], x["date"]))


def explain(rule_id: str) -> str | None:
    """What `kvant explain ID` prints: the title, what it means, why it matters and the standards requirements that apply."""
    rid = rule_id.strip().upper()
    e = get(rid)
    if e is None:
        return None
    lines = [f"{rid}  {e['title']}", "", f"What it means: {e['means']}", "", f"Why it matters: {e['why']}", ""]
    rows = touches(rid)
    if rows:
        lines.append("Standards requirements:")
        for r in rows:
            head = r["standard"] + (f" {r['control']}" if r["control"] else "")
            date = f" ({r['date']})" if r["date"] else ""
            lines.append(f"  {head}{date}: {r['text']}")
    else:
        lines.append("Standards requirements: none apply.")
    return "\n".join(lines)


def markdown() -> str:
    """docs/findings.md, generated from data/findings.yaml (a test keeps them in step)."""
    lines = ["# Findings", "", "Every finding carries one of these stable IDs. `kvant explain ID` prints the same text.", ""]
    for fid, e in entries().items():
        lines += [f"## {fid}", "", f"**{e['title']}**", "", f"What it means: {e['means']}", "",
                  f"Why it matters: {e['why']}", ""]
    return "\n".join(lines)
