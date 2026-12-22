"""Lookups over the IANA registries in data/registry."""

from __future__ import annotations

import functools

from kvant import datastore


@functools.cache
def tls_groups() -> dict[int, dict]:
    return {e["code"]: e for e in datastore.load("registry/tls_groups.yaml").get("groups", [])}


@functools.cache
def tls_group_by_name() -> dict[str, dict]:
    return {e["name"].lower(): e for e in tls_groups().values()}


@functools.cache
def tls_ciphers() -> dict[int, dict]:
    return {e["code"]: e for e in datastore.load("registry/tls_ciphers.yaml").get("ciphers", [])}


@functools.cache
def tls_sigschemes() -> dict[int, dict]:
    return {e["code"]: e for e in datastore.load("registry/tls_sigschemes.yaml").get("sigschemes", [])}


def group_name(code: int | None) -> str:
    if code is None:
        return ""
    e = tls_groups().get(code)
    return e["name"] if e else f"0x{code:04x}"


def group_code(name: str) -> int | None:
    e = tls_group_by_name().get(name.lower())
    return e["code"] if e else None


def cipher_name(code: int | None) -> str:
    if code is None:
        return ""
    e = tls_ciphers().get(code)
    return e["name"] if e else f"0x{code:04x}"


def sigscheme_name(code: int | None) -> str:
    if code is None:
        return ""
    e = tls_sigschemes().get(code)
    return e["name"] if e else f"0x{code:04x}"


def tls13_suites() -> list[int]:
    """TLS 1.3 suites have no key exchange or authentication in the name."""
    return [c for c, e in tls_ciphers().items() if (c >> 8) == 0x13 and e["name"].startswith("TLS_")]


def legacy_suites() -> list[int]:
    """Every pre-1.3 cipher suite in the registry (signalling values excluded)."""
    out = []
    for c, e in tls_ciphers().items():
        n = e["name"]
        if (c >> 8) == 0x13 or "SCSV" in n or "EMPTY_RENEGOTIATION" in n or n.startswith("TLS_NULL_WITH_NULL"):
            continue
        out.append(c)
    return out


@functools.cache
def sigalgs_for_hello() -> list[int]:
    """Signature schemes to offer: every assigned scheme, so servers with
    unusual certificates still answer. Schemes over weak hashes go last, so a
    server that follows client order is not steered to them."""
    deps = ("registry/tls_sigschemes.yaml", "tokens.yaml", "algorithms.yaml")
    kept = datastore.derived_read("sigalgs", deps)
    if isinstance(kept, list) and kept and all(isinstance(c, int) for c in kept):
        return kept
    from kvant.classify import analyse

    codes = [c for c in tls_sigschemes() if c < 0xFE00]

    def key(c):
        weak = analyse(tls_sigschemes()[c]["name"], "signature").verdict == "weak"
        return (weak, c)

    out = sorted(codes, key=key)[:120]
    datastore.derived_write("sigalgs", deps, out)
    return out


@functools.cache
def ssh_names() -> dict[str, dict]:
    out: dict[str, dict] = {}
    for f, kind in (("registry/ssh_kex.yaml", "kex"), ("registry/ssh_enc.yaml", "enc"),
                    ("registry/ssh_mac.yaml", "mac"), ("registry/ssh_pubkey.yaml", "pubkey")):
        for e in datastore.load(f).get(kind, []):
            out[e["name"]] = {**e, "kind": kind}
    for e in datastore.load("registry/ssh_extensions.yaml").get("names", []):
        out.setdefault(e["name"], e)
    return out


@functools.cache
def ike(kind: str) -> dict[int, dict]:
    return {e["code"]: e for e in datastore.load(f"registry/ike_{kind}.yaml").get(kind, [])}


def reset() -> None:
    for f in (tls_groups, tls_group_by_name, tls_ciphers, tls_sigschemes, ssh_names, ike, sigalgs_for_hello):
        f.cache_clear()
