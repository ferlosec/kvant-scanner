"""Pass, fail or inconclusive: the decision behind the exit code.

The levels for --require and the exit codes are in data/scoring.yaml. A run fails
on evidence only. When nothing failed but an asset could not be decided, the run
is not determined: it never passes on a guess and never fails on one.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from kvant import datastore
from kvant import strings as S
from kvant.model import UNKNOWN, ScanResult

t = S.t

PASS, FAIL, INCONCLUSIVE = "pass", "fail", "inconclusive"


@dataclass
class Rules:
    fail_on: list[str] = field(default_factory=list)  # finding severities that fail the run
    min_score: float | None = None
    require: str = ""  # a level from data/scoring.yaml requirements
    new_only: bool = False  # only findings that are new against a baseline count
    max_findings: int = 0  # allowed number of failing findings


def levels() -> dict[str, dict[str, Any]]:
    return datastore.load("scoring.yaml")["requirements"]


def exit_code(outcome: str) -> int:
    return int(datastore.load("scoring.yaml")["exit_codes"][outcome]["code"])


def _fallback(a) -> str:
    tls, ssh = a.details.get("tls") or {}, a.details.get("ssh") or {}
    if tls.get("key_exchange"):
        return (tls["key_exchange"].get("fallback") or {}).get("result") or "inconclusive"
    if ssh:
        return (ssh.get("fallback") or {}).get("result") or "inconclusive"
    return "n/a"


def decide(r: ScanResult, rules: Rules, diff: dict[str, Any] | None = None) -> tuple[str, list[str], list[str]]:
    """(outcome, reasons it failed, reasons it is not determined)."""
    from kvant import view

    bad = {x.lower() for x in rules.fail_on}
    known = list(datastore.load("scoring.yaml")["severities"])
    if bad - set(known):
        raise ValueError(t("gate.bad_severity", given=", ".join(sorted(bad - set(known))), known=", ".join(known)))
    fails: list[str] = []
    open_q: list[str] = []
    if bad:
        failing = [f for f in r.findings if view.severity(f) in bad]
        new = rules.new_only and diff is not None
        if new:
            ids = {x["id"] for x in diff["new"] + diff["regressed"]}
            failing = [f for f in failing if f.id in ids]
        if len(failing) > rules.max_findings:
            names = ", ".join(S.label("severity", x) for x in known if x in bad)
            fails.append(t("gate.findings_new" if new else "gate.findings", n=len(failing), severity=names))
    score = (r.summary.get("overall") or {}).get("score")
    if rules.min_score is not None:
        if score is None:
            open_q.append(t("gate.no_score"))
        elif score < rules.min_score:
            fails.append(t("gate.below", score=f"{score:g}", floor=f"{rules.min_score:g}"))
    if rules.require:
        lv = levels().get(rules.require)
        if lv is None:
            raise ValueError(t("gate.bad_level", given=rules.require, known=", ".join(levels())))
        ok = set(lv["verdicts"])
        for a in r.assets:
            if (a.score or {}).get("score") is None and a.scan_status != "complete":
                open_q.append(t("gate.not_checked", name=a.name))
            elif a.verdict == UNKNOWN:
                open_q.append(t("gate.open", name=a.name))
            elif a.verdict not in ok:
                fails.append(t("gate.short", name=a.name, level=lv["name"]))
            elif lv.get("no_fallback"):
                fb = _fallback(a)
                if fb == "accepted":
                    fails.append(t("gate.fallback", name=a.name))
                elif fb == "inconclusive":
                    open_q.append(t("gate.fallback_open", name=a.name))
        if not r.assets:
            open_q.append(t("gate.no_services"))
    outcome = FAIL if fails else INCONCLUSIVE if open_q else PASS
    return outcome, fails, open_q


def evaluate(r: ScanResult, rules: Rules, diff: dict[str, Any] | None = None) -> tuple[bool, list[str]]:
    outcome, fails, _ = decide(r, rules, diff)
    return outcome != FAIL, fails
