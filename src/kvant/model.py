"""Core records: assets, findings, evidence, scan results.

Everything here is plain data. Classification, scoring and standards live in
their own modules and read their rules from the data files.
"""

from __future__ import annotations

import dataclasses
import functools
import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

# Verdicts, worst first. The labels are fixed vocabulary of the tool, not
# classifications: which algorithm gets which verdict is in data/algorithms.yaml.
WEAK = "weak"
VULNERABLE = "vulnerable"
UNKNOWN = "unknown"
HYBRID = "hybrid"
SAFE = "safe"
VERDICT_ORDER = [WEAK, VULNERABLE, UNKNOWN, HYBRID, SAFE]
VERDICT_LABEL = {
    WEAK: "Broken today",
    VULNERABLE: "Classical",
    UNKNOWN: "Not determined",
    HYBRID: "PQ combined",
    SAFE: "PQ",
}

# Finding status: a finding is either counted (it affects scores) or
# informational (test code, non-security use, vendored code), never dropped.
COUNTED = "counted"
INFORMATIONAL = "informational"


def worst(verdicts) -> str:
    vs = [v for v in verdicts if v]
    if not vs:
        return UNKNOWN
    return min(vs, key=VERDICT_ORDER.index)


def now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


@dataclass
class Evidence:
    """Where a finding came from. `kind` names the evidence type; `data` holds
    sanitised fields (never key material, never credentials)."""

    kind: str  # handshake | file | config | certificate | binary | dependency | dns | cloud | banner
    location: str  # host:port, path:line, image@layer/path, arn
    data: dict[str, Any] = field(default_factory=dict)
    excerpt: str = ""  # one sanitised line or field
    collected: str = field(default_factory=now_iso)


@functools.cache
def _names(cls: type) -> tuple[str, ...]:
    return tuple(f.name for f in dataclasses.fields(cls))


def _fields_of(o: Any) -> Any:
    if dataclasses.is_dataclass(o) and not isinstance(o, type):
        return {n: getattr(o, n) for n in _names(type(o))}
    return str(o)


@dataclass
class Classification:
    algorithm: str  # canonical id from algorithms.yaml
    verdict: str
    reason: str
    rule: str  # rule id that decided
    sources: list[str] = field(default_factory=list)
    params: dict[str, Any] = field(default_factory=dict)


@dataclass
class Context:
    use: str = "unknown"  # security | non-security | unknown
    environment: str = "unknown"  # prod | test | example | vendored | unknown
    exposure: str = "unknown"  # internet | internal | unknown
    data_carrying: bool | None = None
    reasons: list[str] = field(default_factory=list)


@dataclass
class Finding:
    asset_id: str
    title: str
    dimension: str  # scoring dimension id from scoring.yaml
    classification: Classification
    evidence: list[Evidence]
    context: Context = field(default_factory=Context)
    status: str = COUNTED
    agility: str = "unknown"  # config | library | code | unknown
    standards: list[dict[str, Any]] = field(default_factory=list)
    best_effort: str = ""  # label with the limits of a best-effort detection
    id: str = ""
    rule_id: str = ""  # catalogue id from data/findings.yaml, stable across scans
    why: str = ""  # why it matters, from the catalogue
    tier: str = "negotiated"  # negotiated: what current clients get | offered: reachable by legacy clients only

    @property
    def verdict(self) -> str:
        return self.classification.verdict

    def finalise(self) -> Finding:
        if not self.id:
            key = "|".join(
                [self.asset_id, self.title, self.classification.algorithm]
                + [e.location for e in self.evidence]
            )
            self.id = "F-" + hashlib.sha256(key.encode()).hexdigest()[:12]
        return self


@dataclass
class Asset:
    id: str
    type: str  # tls-endpoint | ssh-endpoint | ike-endpoint | domain | repository | file | image | cloud-resource | dependency | third-party
    name: str
    source: str  # how it was discovered
    system: str = ""
    environment: str = "unknown"
    exposure: str = "unknown"
    third_party: str = ""  # provider id when this asset is a dependency on a provider
    tags: dict[str, str] = field(default_factory=dict)
    software: list[dict[str, Any]] = field(default_factory=list)  # fingerprints
    scan_status: str = "complete"  # complete | partial | failed | skipped
    scan_notes: list[str] = field(default_factory=list)
    data_class: str = ""  # used for shelf-life defaults
    verdict: str = UNKNOWN
    score: dict[str, Any] = field(default_factory=dict)
    risk: dict[str, Any] = field(default_factory=dict)
    details: dict[str, Any] = field(default_factory=dict)  # structured probe results (key exchange, clients, backends)


@dataclass
class ScanResult:
    tool_version: str
    started: str
    finished: str = ""
    targets: list[str] = field(default_factory=list)
    scope_file: str = ""
    data_version: dict[str, Any] = field(default_factory=dict)
    assets: list[Asset] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    errors: list[dict[str, str]] = field(default_factory=list)
    refused: list[dict[str, str]] = field(default_factory=list)
    summary: dict[str, Any] = field(default_factory=dict)
    deadlines: list[dict[str, Any]] = field(default_factory=list)
    settings: dict[str, Any] = field(default_factory=dict)
    ai: dict[str, Any] = field(default_factory=dict)

    def asset(self, asset_id: str) -> Asset | None:
        for a in self.assets:
            if a.id == asset_id:
                return a
        return None

    def findings_for(self, asset_id: str) -> list[Finding]:
        return [f for f in self.findings if f.asset_id == asset_id]

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)

    def to_json(self, **kw) -> str:
        # The encoder walks the result itself and asks only what a record's fields are: the same
        # text as encoding to_dict(), without first copying every value of a large scan.
        return json.dumps(self, indent=kw.pop("indent", 2), sort_keys=False, default=_fields_of, **kw)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> ScanResult:
        d = dict(d)
        def keep(cls_, x: dict) -> dict:  # results from older versions carry fields since removed
            names = {fl.name for fl in dataclasses.fields(cls_)}
            return {k: v for k, v in x.items() if k in names}

        assets = [Asset(**keep(Asset, a)) for a in d.pop("assets", [])]
        findings = []
        for f in d.pop("findings", []):
            f = keep(Finding, dict(f))
            f["classification"] = Classification(**keep(Classification, f["classification"]))
            f["evidence"] = [Evidence(**keep(Evidence, e)) for e in f["evidence"]]
            f["context"] = Context(**keep(Context, f.get("context", {})))
            findings.append(Finding(**f))
        known = {fl.name for fl in dataclasses.fields(cls)}
        summary = d.get("summary")
        if isinstance(summary, dict) and "overall" not in summary and "org" in summary:
            summary["overall"] = summary.pop("org")  # results saved before the key was renamed
        return cls(assets=assets, findings=findings, **{k: v for k, v in d.items() if k in known})

    @classmethod
    def from_json(cls, text: str) -> ScanResult:
        return cls.from_dict(json.loads(text))
