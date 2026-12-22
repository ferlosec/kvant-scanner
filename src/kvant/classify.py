"""Split algorithm names into algorithms and classify them.

The decisions all come from data/tokens.yaml and data/algorithms.yaml. This
module only applies them and records which rule decided, so every verdict can
be explained.
"""

from __future__ import annotations

import functools
import re
from dataclasses import dataclass, field
from typing import Any

from kvant import datastore
from kvant.model import HYBRID, SAFE, UNKNOWN, VERDICT_ORDER, Classification, worst

ROLE_PRIMITIVES = {
    "kex": {"kem", "kex"},
    "signature": {"signature"},
    "cipher": {"cipher"},
    "hash": {"hash"},
    "mac": {"mac"},
    "kdf": {"kdf"},
    "protocol": {"protocol"},
}


@dataclass
class Component:
    alg: str
    params: dict[str, Any] = field(default_factory=dict)
    span: tuple[int, int] = (0, 0)
    token: str = ""
    rule_sources: list[str] = field(default_factory=list)

    @property
    def spec(self) -> dict[str, Any]:
        return algorithms().get(self.alg, {})

    @property
    def primitives(self) -> set[str]:
        p = self.spec.get("primitive", [])
        return set([p] if isinstance(p, str) else p)

    @property
    def quantum(self) -> str:
        return self.spec.get("quantum", "none")

    def display(self, role: str = "") -> str:
        tmpl = (self.spec.get("names_by_role") or {}).get(role) or self.spec.get("name", self.alg)
        vals = {k: v for k, v in self.params.items() if v not in (None, "")}

        def sub(m):
            v = vals.get(m.group(1))
            if v is None:
                return ""
            return str(v).upper() if m.group(1) in ("mode", "hash") else str(v)

        out = re.sub(r"\{(\w+)\}", sub, tmpl)
        out = re.sub(r"[-_ ]+$", "", re.sub(r"-{2,}", "-", out)).strip()
        return out.replace("- ", " ").rstrip("-") or self.alg


@dataclass
class Analysis:
    name: str
    role: str
    components: list[Component]
    classification: Classification

    @property
    def verdict(self) -> str:
        return self.classification.verdict


@functools.cache
def algorithms() -> dict[str, dict[str, Any]]:
    return datastore.load("algorithms.yaml").get("algorithms", {})


@functools.cache
def curves() -> dict[str, dict[str, Any]]:
    return datastore.load("algorithms.yaml").get("curves", {})


@functools.cache
def _rules() -> list[tuple[re.Pattern, dict[str, Any]]]:
    out = []
    for r in datastore.load("tokens.yaml").get("rules", []):
        out.append((re.compile(r["match"], re.IGNORECASE), r))
    return out


def reset_caches() -> None:
    algorithms.cache_clear()
    curves.cache_clear()
    _rules.cache_clear()
    global _token_memo
    _token_memo = None


def _norm_param(key: str, val: Any) -> Any:
    if val is None:
        return None
    s = str(val).lower()
    if key in ("bits", "size", "level"):
        try:
            return int(s)
        except ValueError:
            return None
    if key == "hash":
        s = s.replace("-", "").replace("_", "")
        if len(s) == 7 and s.startswith("sha2") and s[4:] in ("224", "256", "384", "512"):
            s = "sha" + s[4:]  # sha2-256 -> sha256
        return s
    if key == "mode":
        return s.replace("_", "-")
    return val


# How a name splits into algorithms depends only on the name and the data files, and a scan
# asks about the same few hundred names every time. The answers are kept beside the parse
# cache so a later start does not compile the token rules at all.
_TOKEN_DEPS = ("tokens.yaml", "algorithms.yaml")
_TOKEN_MEMO_MAX = 4000
_token_memo: dict[str, list[dict[str, Any]]] | None = None
_token_memo_new = 0


def _memo() -> dict[str, list[dict[str, Any]]]:
    global _token_memo
    if _token_memo is None:
        got = datastore.derived_read("tokens", _TOKEN_DEPS)
        _token_memo = got if isinstance(got, dict) else {}
    return _token_memo


def _save_memo() -> None:
    if _token_memo_new and _token_memo is not None and len(_token_memo) <= _TOKEN_MEMO_MAX:
        datastore.derived_write("tokens", _TOKEN_DEPS, _token_memo)


def tokenize(name: str) -> list[Component]:
    """Find every algorithm mentioned in `name`, in order of appearance."""
    global _token_memo_new
    memo = _memo()
    hit = memo.get(name)
    if hit is not None:
        return [Component(alg=c["alg"], params=dict(c["params"]), span=(c["span"][0], c["span"][1]), token=c["token"],
                          rule_sources=list(c["rule_sources"])) for c in hit]
    found = _tokenize(name)
    if len(name) <= 160 and len(memo) < _TOKEN_MEMO_MAX:
        memo[name] = [{"alg": c.alg, "params": dict(c.params), "span": list(c.span), "token": c.token,
                       "rule_sources": list(c.rule_sources)} for c in found]
        if not _token_memo_new:
            import atexit

            atexit.register(_save_memo)
        _token_memo_new += 1
    return found


def _tokenize(name: str) -> list[Component]:
    taken: list[tuple[int, int]] = []
    found: list[Component] = []
    params_only: list[Component] = []
    for rx, rule in _rules():
        for m in rx.finditer(name):
            s, e = m.span()
            if s == e or any(s < te and e > ts for ts, te in taken):
                continue
            taken.append((s, e))
            params = {}
            for g in rule.get("params", []) or []:
                v = _norm_param(g, m.groupdict().get(g))
                if v is not None:
                    params[g] = v
            for k, v in (rule.get("set") or {}).items():
                params[k] = v
            alg = rule["alg"].format(**{k: str(v) for k, v in params.items()}) if "{" in rule["alg"] else rule["alg"]
            srcs = rule.get("source", [])
            c = Component(alg=alg, params=params, span=(s, e), token=m.group(0),
                          rule_sources=[srcs] if isinstance(srcs, str) else list(srcs))
            (params_only if rule.get("kind") == "param" else found).append(c)
    # attach parameter-only tokens (curves) to an algorithm that takes them
    for p in params_only:
        target = None
        for c in found:
            takes = c.spec.get("takes", [])
            if "curve" in takes and "curve" not in c.params:
                target = c
                break
        if target is not None:
            target.params.update(p.params)
        else:
            found.append(p)
    found.sort(key=lambda c: c.span[0])
    return found


def _rule_matches(when: dict[str, Any], params: dict[str, Any]) -> bool:
    for k, v in when.items():
        if k == "bits_lt":
            b = params.get("bits") or params.get("size")
            if b is None or int(b) >= int(v):
                return False
        elif k == "curve_in":
            if params.get("curve") not in v:
                return False
        elif k == "curve_bits_lt":
            cb = curve_bits(params)
            if cb is None or cb >= int(v):
                return False
        elif k == "mode_in":
            if (params.get("mode") or "") not in v:
                return False
        elif k == "hash_in":
            if (params.get("hash") or "") not in v:
                return False
        elif k == "size_in":
            if params.get("size") not in v:
                return False
        elif k == "flag":
            if not params.get(v):
                return False
        else:
            return False
    return True


def curve_bits(params: dict[str, Any]) -> int | None:
    c = params.get("curve")
    if c in curves():
        if c in ("brainpool", "binary-curve", "small-prime-curve") and params.get("bits"):
            return int(params["bits"]) // 2
        return int(curves()[c]["bits"])
    return None


def classify_component(c: Component, role: str = "") -> Classification:
    spec = c.spec
    if not spec:
        return Classification(algorithm=c.alg, verdict=UNKNOWN, reason="Algorithm not in data/algorithms.yaml.",
                              rule="algorithms:missing", params=dict(c.params))
    srcs = datastore.entry_sources(spec)
    verdict = spec.get("verdict", UNKNOWN)
    reason = spec.get("reason", "")
    rule = f"algorithms:{c.alg}"
    legacy = bool(spec.get("legacy"))
    for i, r in enumerate(spec.get("rules", []) or []):
        if _rule_matches(r.get("when", {}), c.params):
            verdict = r.get("verdict", verdict)
            reason = r.get("reason", reason)
            legacy = bool(r.get("legacy", legacy))
            srcs = datastore.entry_sources(r) or srcs
            rule = f"algorithms:{c.alg}.rules[{i}]"
            break
    params = dict(c.params)
    if legacy:
        params["legacy"] = True
    return Classification(algorithm=c.display(role), verdict=verdict, reason=reason, rule=rule,
                          sources=list(srcs), params=params)


def combine(components: list[Component], role: str) -> Classification:
    """Classify a named construction (a TLS group, SSH kex name, cipher suite
    part) for one role. Components outside the role are ignored for the
    verdict but listed in params."""
    wanted = ROLE_PRIMITIVES.get(role)
    relevant = [c for c in components if wanted is None or (c.primitives & wanted)]
    if not relevant:
        return Classification(algorithm="unrecognised", verdict=UNKNOWN,
                              reason="No known algorithm for this role in the name.", rule="tokens:none")
    parts = [classify_component(c, role) for c in relevant]
    if role == "signature":
        # a signature over a broken hash is broken whatever the key type
        for c in components:
            if "hash" in c.primitives:
                h = classify_component(c, role)
                if h.verdict == "weak":
                    parts.append(Classification(algorithm=h.algorithm, verdict="weak",
                                                reason=f"Signature uses {h.algorithm}: {h.reason}",
                                                rule=h.rule, sources=h.sources))
    pq = [p for c, p in zip(relevant, parts[:len(relevant)], strict=True) if c.quantum == "pq"]
    shor = [p for c, p in zip(relevant, parts[:len(relevant)], strict=True) if c.quantum == "shor"]
    extra = parts[len(relevant):]
    if extra:
        return Classification(algorithm=" + ".join(p.algorithm for p in parts[:len(relevant)]), verdict="weak",
                              reason=extra[0].reason, rule=extra[0].rule,
                              sources=sorted({s for p in parts for s in p.sources}),
                              params={"components": [p.algorithm for p in parts]})
    names = " + ".join(p.algorithm for p in parts)
    srcs = sorted({s for p in parts for s in p.sources})
    params = {"components": [p.algorithm for p in parts]}
    if any(p.params.get("legacy") for p in parts):
        params["legacy"] = True
    if pq and shor and role in ("kex", "signature"):
        weak_parts = [p for p in shor if p.verdict == "weak"]
        if weak_parts:
            return Classification(algorithm=names, verdict="weak", reason=weak_parts[0].reason,
                                  rule=weak_parts[0].rule, sources=srcs, params=params)
        return Classification(algorithm=names, verdict=HYBRID,
                              reason=f"Combined: {pq[0].algorithm} combined with classical {shor[0].algorithm}. "
                                     "Secure while either part holds.",
                              rule="combine:hybrid", sources=srcs, params=params)
    v = worst(p.verdict for p in parts)
    decider = next(p for p in parts if p.verdict == v)
    return Classification(algorithm=names, verdict=v, reason=decider.reason, rule=decider.rule,
                          sources=srcs, params=params)


def analyse(name: str, role: str) -> Analysis:
    comps = tokenize(name)
    return Analysis(name=name, role=role, components=comps, classification=combine(comps, role))


def verdict_rank(v: str) -> int:
    return VERDICT_ORDER.index(v) if v in VERDICT_ORDER else VERDICT_ORDER.index(UNKNOWN)


def is_pq(name: str) -> bool:
    return any(c.quantum == "pq" for c in tokenize(name))


def best(verdicts) -> str:
    vs = [v for v in verdicts if v]
    if not vs:
        return UNKNOWN
    return max(vs, key=verdict_rank)


def safe_or_better(v: str) -> bool:
    return v in (HYBRID, SAFE)
