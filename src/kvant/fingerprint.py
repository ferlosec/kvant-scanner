"""Server software and libraries recognised from banners, headers and configuration (data/fingerprints.yaml)."""

from __future__ import annotations

import functools
import re

from kvant import datastore


@functools.cache
def _patterns(where: str) -> list[tuple[str, re.Pattern]]:
    """The patterns for one field, compiled the first time that field is seen."""
    out = []
    for sid, s in datastore.load("fingerprints.yaml")["software"].items():
        for fp in s.get("fingerprints", []):
            if fp["where"] == where:
                out.append((sid, re.compile(fp["match"])))
    return out


def match(where: str, value: str) -> list[dict[str, str]]:
    """Software ids and versions recognised in one field (Server header, SSH banner, SMTP greeting,
    configuration file type, dependency name)."""
    hits = []
    if not value:
        return hits
    for sid, rx in _patterns(where):
        for part in ([value] if where != "http_server" else value.split()):
            m = rx.search(part)
            if m:
                hits.append({"id": sid, "version": m.groupdict().get("ver") or "", "from": where,
                             "evidence": value[:120]})
                break
    return hits
