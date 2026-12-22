"""Context grading: where code lives and what a hash is used for."""

from __future__ import annotations

import fnmatch
import functools
import re

from kvant import datastore
from kvant.model import Context


@functools.cache
def _cfg() -> dict:
    return datastore.load("context.yaml")


def environment(rel_path: str) -> tuple[str, str]:
    """Return (environment, reason) from the path relative to the scan root."""
    rel = rel_path.replace("\\", "/")
    for env in ("vendored", "test", "example"):
        for pat in _cfg()["environment"][env]["patterns"]:
            if fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch("/" + rel, "*/" + pat):
                return env, f"path matches {env} pattern '{pat}'"
    return "prod", "path matches no test, example or vendored pattern"


def _words(text: str) -> set[str]:
    return {w.lower() for w in re.findall(r"[A-Za-z][A-Za-z0-9]*(?:_[A-Za-z0-9]+)*", text)} | {
        p.lower() for w in re.findall(r"[A-Za-z0-9_]+", text) for p in re.split(r"_|(?<=[a-z])(?=[A-Z])", w) if p}


def use(algorithm: str, window_text: str) -> tuple[str, str]:
    """Return (use, reason) for a hash-like algorithm; other algorithms are
    always security use."""
    graded = {a.upper().replace("-", "") for a in _cfg()["graded_algorithms"]["hashes"]["list"]}
    if algorithm.upper().replace("-", "").split()[0] not in graded:
        return "security", f"{algorithm} is only used for security purposes"
    u = _cfg()["use"]
    for flag in u["non_security"]["flags"]:
        if flag.replace(" ", "") in window_text.replace(" ", ""):
            return "non-security", f"explicit flag '{flag}'"
    words = _words(window_text)
    sec = sorted(words & {w.lower() for w in u["security"]["words"]})
    non = sorted(words & {w.lower() for w in u["non_security"]["words"]})
    if sec:
        return "security", f"security term(s) nearby: {', '.join(sec[:4])}"
    if non:
        return "non-security", f"non-security term(s) nearby: {', '.join(non[:4])}"
    return "unknown", "no security or non-security terms nearby; treated as security use"


def window(lines: list[str], idx: int) -> str:
    n = int(_cfg()["use"]["window"]["lines"])
    return "\n".join(lines[max(0, idx - n): idx + n + 1])


def grade(rel_path: str, algorithm: str, lines: list[str], idx: int) -> Context:
    env, env_reason = environment(rel_path)
    u, u_reason = use(algorithm, window(lines, idx))
    return Context(use=u, environment=env, exposure="unknown", data_carrying=None,
                   reasons=[env_reason, u_reason])
