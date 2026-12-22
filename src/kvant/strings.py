"""The one strings file (data/strings.yaml): every word the terminal, the web
console and the report print, and the fixed vocabulary of verdicts."""

from __future__ import annotations

from typing import Any

from kvant import datastore


def table() -> dict[str, Any]:
    return datastore.load("strings.yaml")


def raw(key: str = "") -> Any:
    """The node at a dotted key as it is in the file: a table, a list or a string."""
    node: Any = table()
    for part in filter(None, key.split(".")):
        node = node[part]
    return node


def t(key: str, **kw: Any) -> str:
    """The string at a dotted key, with its fields filled in."""
    node: Any = table()
    for part in key.split("."):
        node = node[part]
    return str(node).format(**kw) if kw else str(node)


def kx_verdict(status: str) -> str:
    """The key exchange verdict id for a recorded status."""
    return table()["key_exchange"]["status"].get(status or "inconclusive", "not-determined")


def auth_verdict(status: str) -> str:
    return table()["authentication"]["status"].get(status or "inconclusive", "not-determined")


def label(kind: str, vid: str) -> str:
    e = table()[kind]
    return (e.get("verdicts") or e)[vid]["label"]


def colour(kind: str, vid: str) -> str:
    """green, yellow, red, grey or none: the status token a verdict or severity is drawn in."""
    e = table()[kind]
    return (e.get("verdicts") or e)[vid]["colour"]


def rank(vid: str) -> int:
    return table()["key_exchange"]["verdicts"][vid]["rank"]


def is_pq(vid: str) -> bool:
    return bool(table()["key_exchange"]["verdicts"][vid]["pq"])


def theme() -> dict[str, Any]:
    return datastore.load("theme.yaml")


def status_hex(name: str, mode: str = "dark") -> str:
    return theme()["tokens"][mode][name]
