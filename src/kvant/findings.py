"""Build findings from classifier output or a named check."""

from __future__ import annotations

from kvant import datastore
from kvant.classify import analyse
from kvant.model import COUNTED, INFORMATIONAL, Classification, Context, Evidence, Finding

ROLE_DIMENSION = {"kex": "key_exchange", "signature": "authentication", "cipher": "symmetric_hash",
                  "hash": "symmetric_hash", "mac": "symmetric_hash", "kdf": "symmetric_hash",
                  "protocol": "protocol_hygiene"}


def from_name(asset_id: str, title: str, dimension: str, name: str, role: str, evidence: list[Evidence],
              context: Context | None = None, best_effort: str = "", status: str = COUNTED,
              agility: str = "unknown") -> Finding:
    a = analyse(name, role)
    if a.classification.rule == "tokens:none" and a.components:
        # the name holds a known algorithm of another kind (an ML-DSA call
        # matched by a key exchange rule): classify it in its own role
        prim = sorted(a.components[0].primitives)
        alt = {"kem": "kex", "pke": "signature"}.get(prim[0], prim[0]) if prim else role
        a = analyse(name, alt)
        if alt != role:
            dimension = ROLE_DIMENSION.get(alt, dimension)
    c = a.classification
    c.params.setdefault("input", name)
    return Finding(asset_id=asset_id, title=title, dimension=dimension, classification=c, evidence=evidence,
                   context=context or Context(), status=status, best_effort=best_effort,
                   agility=agility).finalise()


def from_classification(asset_id: str, title: str, dimension: str, c: Classification, evidence: list[Evidence],
                        context: Context | None = None, best_effort: str = "", status: str = COUNTED,
                        agility: str = "unknown") -> Finding:
    return Finding(asset_id=asset_id, title=title, dimension=dimension, classification=c, evidence=evidence,
                   context=context or Context(), status=status, best_effort=best_effort,
                   agility=agility).finalise()


def check(asset_id: str, check_id: str, evidence: list[Evidence], detail: str = "",
          context: Context | None = None, title: str = "") -> Finding:
    spec = datastore.load("checks.yaml")["checks"][check_id]
    reason = spec["reason"] + (f" {detail}" if detail else "")
    c = Classification(algorithm=check_id, verdict=spec["verdict"], reason=reason, rule=f"checks:{check_id}",
                       sources=datastore.entry_sources(spec))
    status = COUNTED if spec.get("status", COUNTED) == COUNTED else INFORMATIONAL
    return Finding(asset_id=asset_id, title=title or spec["title"], dimension=spec["dimension"],
                   classification=c, evidence=evidence, context=context or Context(), status=status,
                   agility="config", tier=spec.get("tier", "negotiated")).finalise()


def is_setting(f: Finding) -> bool:
    """True for a check marked `algorithm: false`: a transport setting, not an algorithm or a protocol version."""
    rule = f.classification.rule
    return rule.startswith("checks:") and \
        datastore.load("checks.yaml")["checks"].get(rule[7:], {}).get("algorithm") is False


def check_spec(check_id: str) -> dict:
    return datastore.load("checks.yaml")["checks"][check_id]
