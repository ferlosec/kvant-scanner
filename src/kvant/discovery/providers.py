"""Recognise third-party providers from CNAME and MX targets."""

from __future__ import annotations

from kvant import datastore


def match(target: str, kind: str) -> tuple[str, dict] | None:
    t = target.lower().rstrip(".")
    for pid, p in datastore.load("providers.yaml").get("providers", {}).items():
        for suffix in p.get(kind, []) or []:
            s = suffix.lower()
            if (s.startswith(".") and t.endswith(s)) or t == s or (not s.startswith(".") and s in t):
                return pid, p
    return None
