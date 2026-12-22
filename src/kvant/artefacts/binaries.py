"""Binary analysis (best effort): linked libraries from ELF DT_NEEDED, PE
import tables and Mach-O load commands; embedded library version strings;
Go build information; and cryptographic constants.

Limits: statically linked, stripped, packed or obfuscated binaries can hide
any of these. A found constant shows an algorithm is compiled in, not that it
is used.
"""

from __future__ import annotations

import functools
import re
import struct
from pathlib import Path
from typing import Any

from kvant import datastore
from kvant.artefacts.deps import Dep, findings_for
from kvant.code import context as ctxmod
from kvant.code.walk import iter_files
from kvant.findings import from_name
from kvant.model import INFORMATIONAL, Context, Evidence, Finding

MAX_BINARY = 64 * 1024 * 1024
BEST_EFFORT = ("Binary analysis is best effort: statically linked, stripped or packed binaries can hide libraries, "
               "versions and constants. A constant shows an algorithm is compiled in, not that it is called.")


def is_binary(head: bytes) -> str | None:
    if head[:4] == b"\x7fELF":
        return "elf"
    if head[:2] == b"MZ":
        return "pe"
    if head[:4] in (b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe"):
        return "macho"
    return None


def elf_needed(data: bytes) -> list[str]:
    if len(data) < 64:
        return []
    is64 = data[4] == 2
    end = "<" if data[5] == 1 else ">"
    try:
        if is64:
            shoff = struct.unpack_from(end + "Q", data, 0x28)[0]
            shentsize, shnum = struct.unpack_from(end + "HH", data, 0x3A)
        else:
            shoff = struct.unpack_from(end + "I", data, 0x20)[0]
            shentsize, shnum = struct.unpack_from(end + "HH", data, 0x2E)
        if shnum == 0 or shnum > 4096 or shoff + shnum * shentsize > len(data):
            return []
        sections = []
        for i in range(shnum):
            off = shoff + i * shentsize
            if is64:
                _n, stype, _f, _a, soff, ssize, slink = struct.unpack_from(end + "IIQQQQI", data, off)
            else:
                _n, stype, _f, _a, soff, ssize, slink = struct.unpack_from(end + "IIIIIII", data, off)
            sections.append((stype, soff, ssize, slink))
        out = []
        for stype, soff, ssize, slink in sections:
            if stype != 6 or slink >= len(sections):  # SHT_DYNAMIC
                continue
            _st, stroff, strsize, _ = sections[slink]
            entsize = 16 if is64 else 8
            for j in range(0, min(ssize, 65536), entsize):
                if soff + j + entsize > len(data):
                    break
                tag, val = struct.unpack_from(end + ("qQ" if is64 else "iI"), data, soff + j)
                if tag == 0:
                    break
                if tag == 1 and val < strsize:  # DT_NEEDED
                    s = data[stroff + val: data.find(b"\x00", stroff + val, stroff + strsize)]
                    out.append(s.decode("ascii", "replace"))
        return out
    except struct.error:
        return []


def pe_imports(data: bytes) -> list[str]:
    """DLL names from the import table (best effort, no relocation walking)."""
    return sorted({m.group(0).decode("ascii", "replace") for m in re.finditer(rb"[A-Za-z0-9_.\-]{2,64}\.dll", data[:16 * 1024 * 1024],
                                                                            re.I)})[:200]


def macho_dylibs(data: bytes) -> list[str]:
    return sorted({m.group(1).decode("ascii", "replace").rsplit("/", 1)[-1]
                   for m in re.finditer(rb"(/[\w./@+-]{3,200}\.dylib)\x00", data[:16 * 1024 * 1024])})[:200]


@functools.cache
def _cfg():
    d = datastore.load("binaries.yaml")
    libs = [(re.compile(e["match"]), e) for e in d["linked_libraries"]]
    vers = [(re.compile(e["match"].encode("latin-1")), e) for e in d["version_strings"]]
    consts = []
    for e in d["constants"]:
        pats = [bytes.fromhex(e["hex"])] + ([bytes.fromhex(e["alt_hex"])] if e.get("alt_hex") else [])
        consts.append((pats, e))
    return libs, vers, consts


def analyse(data: bytes) -> dict[str, Any]:
    kind = is_binary(data[:4])
    libs_rx, vers_rx, consts = _cfg()
    needed = elf_needed(data) if kind == "elf" else pe_imports(data) if kind == "pe" else macho_dylibs(data)
    linked = []
    for n in needed:
        for rx, e in libs_rx:
            m = rx.search(n)
            if m:
                linked.append({"file": n, "library": e["library"], "abi": m.groupdict().get("ver", "")})
    versions = []
    for rx, e in vers_rx:
        for m in list(rx.finditer(data))[:3]:
            versions.append({"library": e["library"], "version": m.group("ver").decode("ascii", "replace"),
                             "ecosystem": e["ecosystem"], "package": e["package"],
                             "offset": m.start()})
    found = []
    for pats, e in consts:
        for p in pats:
            off = data.find(p)
            if off >= 0:
                found.append({"name": e["name"], "alg": e["alg"], "offset": off})
                break
    return {"format": kind, "needed": needed[:50], "linked": linked, "versions": versions, "constants": found}


def scan(root: Path, asset, max_files: int = 200_000, label: str = "") -> list[Finding]:
    root = root.resolve()
    out: list[Finding] = []
    for p in iter_files(root, max_files=max_files):
        try:
            with p.open("rb") as fh:
                head = fh.read(4)
                if not is_binary(head) or p.stat().st_size > MAX_BINARY:
                    continue
                fh.seek(0)
                data = fh.read(MAX_BINARY)
        except OSError:
            continue
        rel = (label + "/" if label else "") + (p.relative_to(root).as_posix() if root.is_dir() else p.name)
        out.extend(findings_for_binary(asset, rel, data))
    return out


def findings_for_binary(asset, rel: str, data: bytes) -> list[Finding]:
    info = analyse(data)
    env, env_reason = ctxmod.environment(rel)
    ctx = Context(use="security", environment=env, reasons=[env_reason, "compiled binary"])
    out: list[Finding] = []
    deps = []
    seen = set()
    for v in info["versions"]:
        key = (v["package"], v["version"])
        if key in seen:
            continue
        seen.add(key)
        deps.append(Dep(v["ecosystem"], v["package"], v["version"].split("p")[0] if v["package"] == "openssh"
                        else v["version"].rstrip("abcdefghijklmnopqrstuvwxyz"), rel))
    for f in findings_for(asset, deps, ctx):
        f.best_effort = BEST_EFFORT
        f.evidence[0].kind = "binary"
        f.evidence[0].data.update({"format": info["format"], "linked": info["linked"][:10]})
        out.append(f)
    if info["linked"] and not deps:
        libs = sorted({x["library"] for x in info["linked"]})
        f = from_name(asset.id, f"Binary links {', '.join(libs)} ({rel})", "crypto_agility", " ".join(libs), "kex",
                      [Evidence(kind="binary", location=rel, data={"linked": info["linked"]},
                                excerpt=", ".join(x["file"] for x in info["linked"][:5]))], ctx,
                      best_effort=BEST_EFFORT, status=INFORMATIONAL, agility="library")
        out.append(f)
    for c in info["constants"]:
        f = from_name(asset.id, f"{c['name']} in {rel}", "symmetric_hash" if c["alg"] in ("AES", "SHA-256", "SHA-1", "MD5", "DES")
                      else "key_exchange", c["alg"], "cipher" if c["alg"] in ("AES", "DES") else "hash",
                      [Evidence(kind="binary", location=f"{rel}@0x{c['offset']:x}", data=c, excerpt=c["name"])], ctx,
                      best_effort=BEST_EFFORT, status=INFORMATIONAL, agility="code")
        out.append(f)
    return out
