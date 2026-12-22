"""`kvant update`: refresh data files.

Two parts:
1. Protocol registries are rebuilt from the IANA CSV files named in
   sources.yaml (TLS cipher suites, groups, signature schemes; SSH names; IKEv2
   transforms).
2. Every other data file is fetched from meta.update_url in sources.yaml and
   validated (schema and sources) before it replaces the local copy.

Files are written to the user data directory, never into the installed
package. Nothing fetched is executed: data files are parsed with yaml.safe_load.
"""

from __future__ import annotations

import csv
import io
from datetime import date
from pathlib import Path
from typing import Any

import httpx
import yaml

from kvant import __version__, datastore

MAX_BYTES = 8 * 1024 * 1024

REGISTRIES = {
    # output file: (collection key, [(source id, column map)])
    "registry/tls_ciphers.yaml": ("ciphers", "iana-tls-ciphers-csv"),
    "registry/tls_groups.yaml": ("groups", "iana-tls-groups-csv"),
    "registry/tls_sigschemes.yaml": ("sigschemes", "iana-tls-sigschemes-csv"),
    "registry/ssh_kex.yaml": ("kex", "iana-ssh-kex-csv"),
    "registry/ssh_enc.yaml": ("enc", "iana-ssh-enc-csv"),
    "registry/ssh_mac.yaml": ("mac", "iana-ssh-mac-csv"),
    "registry/ssh_pubkey.yaml": ("pubkey", "iana-ssh-pubkey-csv"),
    "registry/ike_encr.yaml": ("encr", "iana-ikev2-encr-csv"),
    "registry/ike_prf.yaml": ("prf", "iana-ikev2-prf-csv"),
    "registry/ike_integ.yaml": ("integ", "iana-ikev2-integ-csv"),
    "registry/ike_ke.yaml": ("ke", "iana-ikev2-ke-csv"),
}


def _fetch(client: httpx.Client, url: str) -> bytes:
    with client.stream("GET", url) as r:
        r.raise_for_status()
        buf = bytearray()
        for chunk in r.iter_bytes():
            buf.extend(chunk)
            if len(buf) > MAX_BYTES:
                raise ValueError(f"{url}: larger than {MAX_BYTES} bytes")
        return bytes(buf)


def _hex_pair(v: str) -> int | None:
    v = v.strip().strip('"')
    if "-" in v or "*" in v:
        return None
    parts = [p.strip() for p in v.split(",")]
    try:
        if len(parts) == 2:
            return (int(parts[0], 16) << 8) | int(parts[1], 16)
        return int(parts[0], 0)
    except ValueError:
        return None


def _status(rec: str, extra: str = "") -> str:
    rec = (rec or "").strip()
    return {"Y": "recommended", "N": "not-recommended", "D": "discouraged"}.get(rec, extra.strip().lower() or "unspecified")


def convert(source_id: str, raw: bytes) -> list[dict[str, Any]]:
    """Convert one IANA CSV to entries. Pure function; tested offline."""
    text = raw.decode("utf-8", errors="replace")
    rows = list(csv.DictReader(io.StringIO(text)))
    out: list[dict[str, Any]] = []
    for r in rows:
        r = {(k or "").strip(): (v or "").strip() for k, v in r.items()}
        if source_id in ("iana-tls-ciphers-csv", "iana-tls-groups-csv", "iana-tls-sigschemes-csv"):
            name = r.get("Description", "")
            if not name or name.lower().startswith(("unassigned", "reserved")):
                continue
            code = _hex_pair(r.get("Value", ""))
            if code is None:
                continue
            name = name.replace(" (OBSOLETE)", "")
            e = {"code": code, "name": name, "status": _status(r.get("Recommended", "")),
                 "ref": r.get("Reference", ""), "source": source_id}
            if "(OBSOLETE)" in r.get("Description", "") or "Obsolete" in r.get("Comment", ""):
                e["obsolete"] = True
            if r.get("Comment"):
                e["comment"] = r["Comment"][:200]
            out.append(e)
        elif source_id.startswith("iana-ssh-"):
            name = next(iter(r.values()), "")
            if not name or name.lower().startswith(("unassigned", "reserved")):
                continue
            e = {"name": name, "ref": r.get("Reference", ""), "source": source_id}
            ok = r.get("OK to Implement")
            if ok:
                e["status"] = {"MUST": "recommended", "SHOULD": "recommended", "MAY": "unspecified",
                               "SHOULD NOT": "discouraged", "MUST NOT": "discouraged"}.get(ok.upper(), ok.lower())
            out.append(e)
        elif source_id.startswith("iana-ikev2-"):
            num, name = r.get("Number", ""), r.get("Name", "")
            if not name or name.lower().startswith(("unassigned", "reserved", "private")) or "-" in num:
                continue
            try:
                code = int(num)
            except ValueError:
                continue
            st = r.get("Status", "")
            e = {"code": code, "name": name, "status": "deprecated" if "DEPRECATED" in st.upper() else "unspecified",
                 "ref": r.get("Reference", r.get("IKEv2 Reference", "")), "source": source_id}
            out.append(e)
    return out


def write_registry(path: Path, key: str, entries: list[dict[str, Any]]) -> None:
    doc = {"meta": {"updated": date.today().isoformat(), "generated_by": f"kvant update {__version__}"}, key: entries}
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(yaml.safe_dump(doc, sort_keys=False, allow_unicode=True, width=200), encoding="utf-8")
    tmp.replace(path)


def update_registries(dest: Path, client: httpx.Client, log=print) -> int:
    srcs = datastore.sources()
    n = 0
    for out_name, (key, sid) in REGISTRIES.items():
        url = srcs[sid]["url"]
        entries = convert(sid, _fetch(client, url))
        if not entries:
            raise ValueError(f"{url}: no entries parsed, refusing to write an empty registry")
        write_registry(dest / out_name, key, entries)
        log(f"  {out_name:<34} {len(entries):>4} entries  {url}")
        n += 1
    return n


def data_file_names() -> list[str]:
    names = []
    for sub in ("", "standards", "rules"):
        names.extend(datastore.list_files(sub))
    return [n for n in names if not n.startswith("registry/")]


def update_data_files(dest: Path, client: httpx.Client, log=print) -> tuple[int, list[str]]:
    base = datastore.sources() and datastore.load("sources.yaml")["meta"]["update_url"]
    problems: list[str] = []
    fetched: dict[str, dict] = {}
    for name in ["sources.yaml"] + [n for n in data_file_names() if n != "sources.yaml"]:
        try:
            doc = yaml.safe_load(_fetch(client, base + name))
        except (httpx.HTTPError, ValueError, yaml.YAMLError) as e:
            problems.append(f"{name}: {e}")
            continue
        if not isinstance(doc, dict):
            problems.append(f"{name}: not a mapping")
            continue
        fetched[name] = doc
    # validate against the fetched sources so new source ids are accepted
    srcdoc = fetched.get("sources.yaml")
    if srcdoc is None:
        return 0, problems + ["sources.yaml could not be fetched; nothing written"]
    probs = datastore.validate("sources.yaml", srcdoc)
    known = srcdoc.get("sources", {})
    for name, doc in fetched.items():
        if name == "sources.yaml":
            continue
        for path, entry in datastore._entries(doc):
            ids = datastore.entry_sources(entry) if isinstance(entry, dict) else []
            if not ids or any(i not in known for i in ids):
                probs.append(f"{name}: {path} source missing or unknown")
    if probs:
        return 0, problems + probs + ["validation failed; nothing written"]
    for name, doc in fetched.items():
        p = dest / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(yaml.safe_dump(doc, sort_keys=False, allow_unicode=True, width=200), encoding="utf-8")
        log(f"  {name:<34} updated {doc.get('meta', {}).get('updated', '?')}")
    return len(fetched), problems


def run(registries_only: bool = False, log=print) -> int:
    dest = datastore.user_dir()
    dest.mkdir(parents=True, exist_ok=True)
    headers = {"User-Agent": f"kvant-scanner/{__version__} (data update)"}
    with httpx.Client(timeout=30, follow_redirects=True, headers=headers) as client:
        rc = 0
        if not registries_only:
            n, problems = update_data_files(dest, client, log)
            for p in problems:
                log(f"  {p}")
            if problems and n == 0:
                rc = 1
        update_registries(dest, client, log)
    datastore.clear_cache()
    log(f"  data directory: {dest}")
    return rc
