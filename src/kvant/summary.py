"""The four-sentence summary of a scan.

A template builds it from the result. When a model is configured the model
writes it instead, from the result and the strings file and nothing else.
Either way each sentence is checked against the result before it is shown: a
sentence that holds a number or a name the result does not hold is dropped."""

from __future__ import annotations

import json
import re
from typing import Any

from kvant import strings as S
from kvant.model import ScanResult

t = S.t


def facts(r: ScanResult) -> dict[str, Any]:
    """The counts the summary states, kept in the result so each one can be found there."""
    from kvant import present

    svc = present.services(r)
    classical = [s for s in svc if s["verdict"]["id"] in ("classical-only", "pq-unused")]
    undecided = [s for s in svc if s["verdict"]["id"] == "not-determined"]
    auth: dict[str, int] = {}
    for s in svc:
        auth[s["auth"]["label"]] = auth.get(s["auth"]["label"], 0) + 1
    rd = present.readiness(r)
    dl = [d for d in present.deadlines(r) if d["date"] and d["services"]]
    ahead = sorted((d for d in dl if not d["passed"]), key=lambda d: d["date"])
    behind = sorted((d for d in dl if d["passed"]), key=lambda d: d["date"], reverse=True)
    near = (ahead or behind or [None])[0]
    return {
        "services": len(svc),
        "overall": min((s["verdict"] for s in svc), key=lambda v: S.rank(v["id"]))["label"] if svc else "",
        "classical": len(classical), "classical_services": [s["name"] for s in classical],
        "pq": sum(1 for s in svc if S.is_pq(s["verdict"]["id"])), "not_determined": len(undecided),
        "split": [{"service": s["name"], "addresses": [{"address": a["address"], "verdict": a["verdict"]["label"]}
                                                       for a in s["address_rows"]]}
                  for s in svc if len({a["verdict"]["id"] for a in s["address_rows"]}) > 1],
        "authentication": auth,
        "readiness": None if rd["score"] is None else round(rd["score"]),
        "max": rd["max"], "met": rd["met"], "part": rd["part"], "total": rd["total"], "high": rd["high"],
        "deadline": {k: near[k] for k in ("name", "date", "days", "passed", "services")} if near else None,
    }


def _names(names: list[str], limit: int = 3) -> str:
    if len(names) <= limit:
        return ", ".join(names)
    return ", ".join(names[:limit]) + " " + t("summary.and_more", n=len(names) - limit)


def template(r: ScanResult, f: dict[str, Any] | None = None) -> list[str]:
    f = f or facts(r)
    if not f["services"]:
        if f["readiness"] is None:
            return [t("summary.no_services")]
        return [t("summary.code_only", score=f["readiness"], max=f["max"], n=f["met"], m=f["total"], p=f["part"], high=f["high"])]
    if f["readiness"] is None:
        score = t("summary.no_score")
    else:
        score = t("summary.score", score=f["readiness"], max=f["max"], n=f["met"], m=f["total"], p=f["part"])
    out = [t("summary.overall", verdict=f["overall"], score=score)]  # one line: the verdict, then the score
    one = f["services"] == 1
    if f["classical"]:
        second = t("summary.classical_one" if one else "summary.classical", n=f["classical"], m=f["services"],
                   names=_names(f["classical_services"]))
    elif f["pq"]:
        second = t("summary.classical_none_one" if one else "summary.classical_none", n=f["pq"], m=f["services"])
    else:
        second = t("summary.open_one" if one else "summary.open", n=f.get("not_determined", 0), m=f["services"])
    for sp in f["split"][:2]:
        second += "; " + t("summary.split", service=sp["service"],
                          parts=", ".join(f"{a['address']} {a['verdict']}" for a in sp["addresses"]))
    out.append(second + ".")
    auth = sorted(f["authentication"].items(), key=lambda kv: -kv[1])
    if len(auth) == 1:
        out.append(t("summary.auth_one" if one else "summary.auth", verdict=auth[0][0], n=auth[0][1], m=f["services"]))
    else:
        out.append(t("summary.auth_mixed", parts=", ".join(f"{n} {v}" for v, n in auth)))
    d = f["deadline"]
    if d is None:
        out.append(t("summary.deadline_none"))
    elif d["passed"]:
        out.append(t("summary.deadline_passed_one" if d["services"] == 1 else "summary.deadline_passed",
                     name=d["name"], date=d["date"], n=d["services"]))
    else:
        out.append(t("summary.deadline_next_one" if d["services"] == 1 else "summary.deadline_next",
                     name=d["name"], date=d["date"], days=d["days"], n=d["services"]))
    return out


# ---------------------------------------------------------------- grounding
def _haystack(doc: Any) -> tuple[set[str], str]:
    """Every number in a result, and all its text, lower case."""
    numbers: set[str] = set()
    texts: list[str] = []

    def walk(x: Any) -> None:
        if isinstance(x, bool) or x is None:
            return
        if isinstance(x, (int, float)):
            numbers.update({str(x), str(round(x)), str(abs(round(x)))})
        elif isinstance(x, str):
            texts.append(x)
        elif isinstance(x, dict):
            for k, v in x.items():
                texts.append(str(k))
                walk(v)
        elif isinstance(x, (list, tuple)):
            for v in x:
                walk(v)

    walk(doc)
    blob = "\n".join(texts).lower()
    numbers.update(re.findall(r"\d+(?:\.\d+)?", blob))
    return numbers, blob


def grounded(sentence: str, numbers: set[str], blob: str) -> bool:
    """True when every number, name and upper-case label in the sentence is in the result or the vocabulary."""
    vocab = " ".join(e["label"] for k in ("key_exchange", "authentication") for e in S.table()[k]["verdicts"].values())
    vocab = (vocab + " " + " ".join(e["label"] for e in S.table()["severity"].values())).lower()
    for tok in re.findall(r"[A-Za-z0-9][A-Za-z0-9._:/+-]*", sentence):
        tok = tok.rstrip(".,:;")
        if re.fullmatch(r"\d+(?:\.\d+)?", tok):
            if tok not in numbers:
                return False
        elif re.search(r"\d", tok) or re.search(r"[.:/]", tok) or (tok.isupper() and len(tok) > 1):
            low = tok.lower()
            if low not in blob and low not in vocab:
                return False
    return True


def checked(sentences: list[str], result: dict[str, Any]) -> list[str]:
    """At most four sentences inside the word budget, each one grounded in the result."""
    numbers, blob = _haystack(result)
    budget = int(S.table()["summary"]["words"])
    out: list[str] = []
    for s in sentences:
        s = " ".join(s.split())
        if not s or not grounded(s, numbers, blob):
            continue
        if len(out) == 4 or sum(len(x.split()) for x in [*out, s]) > budget:
            break
        out.append(s)
    return out


def _split(text: str) -> list[str]:
    return [s.strip() for s in re.split(r"(?<=[.])\s+(?=[A-Z0-9])", " ".join(text.split())) if s.strip()]


def brief(r: ScanResult, f: dict[str, Any] | None = None) -> dict[str, Any]:
    """The part of the result a summary may speak of, taken from the result alone: the stored facts, each
    service with its verdicts and addresses, readiness and deadlines. The model gets this and nothing else of
    the scan, and every sentence is checked against it."""
    f = f if f is not None else facts(r)
    from kvant import present

    return {"facts": f, "services": [{k: s[k] for k in ("name", "score", "negotiated", "preferred", "fallback")}
                                     | {"verdict": s["verdict"]["label"], "authentication": s["auth"]["label"],
                                        "addresses": [{"address": a["address"], "verdict": a["verdict"]["label"]}
                                                      for a in s["address_rows"]]}
                                     for s in present.services(r)],
            "readiness": present.readiness(r), "deadlines": present.deadlines(r)}


def build(r: ScanResult, ai: dict[str, Any] | None = None) -> list[str]:
    """Write the summary into the result (summary.facts, summary.sentences) and return the sentences."""
    f = facts(r)
    r.summary["facts"] = f
    doc = brief(r, f)
    out: list[str] = []
    if ai and ai.get("enabled") and ai.get("model"):
        from kvant import datastore
        from kvant.ai import assist

        with open(datastore.path_of("strings.yaml"), encoding="utf-8") as fh:
            prompt = "\n\n".join([t("summary.prompt", words=S.table()["summary"]["words"]),
                                  json.dumps(doc, default=str, sort_keys=True), fh.read()])
        text = assist.chat(prompt, ai)
        if text:
            out = checked(_split(text), doc)
    if not out:
        out = checked(template(r, f), doc)
    r.summary["sentences"] = out
    return out


def sentences(r: ScanResult) -> list[str]:
    """The stored summary, or the template for a result saved without one."""
    got = r.summary.get("sentences")
    if got:
        return list(got)
    f = facts(r)
    return checked(template(r, f), brief(r, f))
