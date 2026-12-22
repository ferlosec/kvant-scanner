"""Versioned data files.

Every classification, standard, deadline, weight, template, port, provider and
vendor version the tool uses comes from a YAML file under kvant/data. Each entry
names one or more ids from sources.yaml, and each source carries a URL and the
date it was retrieved. `kvant update` writes newer files to the user data
directory; those win when their meta.updated date is newer than the bundled
copy.
"""

from __future__ import annotations

import functools
import hashlib
import json
import os
from datetime import date, datetime
from pathlib import Path
from typing import Any

from kvant import __version__

BUNDLED = Path(__file__).resolve().parent / "data"
APP = "kvant"


class DataError(Exception):
    pass


def user_dir() -> Path:
    override = os.environ.get("KVANT_DATA_DIR")
    if override:
        return Path(override)
    from kvant import paths

    return Path(paths.user_dir("data", APP)) / "data"


def _parse_yaml(fh) -> Any:
    """The YAML parser is loaded only when a file is not in the parse cache."""
    import yaml

    return yaml.load(fh, Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader))  # noqa: S506 - a safe loader  # nosec B506


# ---------------------------------------------------------------- parse cache
# Parsing YAML is the slowest part of starting a scan. Each parsed file is kept as
# JSON, keyed by the file's path, size and modification time, so an edited or
# updated file is always parsed again. The cache is a copy: deleting it changes
# nothing but the next start time. Set KVANT_NO_CACHE=1 to do without it.
def _cache_file(path) -> Path | None:
    if os.environ.get("KVANT_NO_CACHE"):
        return None
    try:
        st = os.stat(path)
    except (OSError, TypeError):
        return None
    home = os.environ.get("KVANT_HOME")
    if home:
        root = Path(home) / "cache"
    else:
        from kvant import paths

        root = Path(paths.user_dir("cache", APP))
    key = hashlib.sha256(f"{__version__}|2|{path}|{st.st_size}|{st.st_mtime_ns}".encode()).hexdigest()[:32]
    return root / "parsed" / f"{key}.json"


def _encode(doc: Any) -> Any:
    """The document in a form JSON keeps exactly. Dates and mappings with keys that are not text
    (port numbers, code points) are tagged and restored on the way back. Raises TypeError for a
    value JSON cannot carry, and the file is then parsed every time."""
    if isinstance(doc, dict):
        if all(isinstance(k, str) for k in doc):
            return {k: _encode(v) for k, v in doc.items()}
        return {"\x00map": [[_encode(k), _encode(v)] for k, v in doc.items()]}
    if isinstance(doc, list):
        return [_encode(v) for v in doc]
    if isinstance(doc, datetime):
        return {"\x00datetime": doc.isoformat()}
    if isinstance(doc, date):
        return {"\x00date": doc.isoformat()}
    if doc is None or isinstance(doc, (str, int, float, bool)):
        return doc
    raise TypeError(type(doc).__name__)


def _from_json(d: dict[str, Any]) -> Any:
    if len(d) == 1:
        if "\x00date" in d:
            return date.fromisoformat(d["\x00date"])
        if "\x00datetime" in d:
            return datetime.fromisoformat(d["\x00datetime"])
        if "\x00map" in d:
            return {k: v for k, v in d["\x00map"]}
    return d


def _read_yaml(path) -> Any:
    cf = _cache_file(path)
    if cf is not None:
        try:
            with cf.open("r", encoding="utf-8") as fh:
                return json.load(fh, object_hook=_from_json)
        except (OSError, ValueError):
            pass
    with path.open("r", encoding="utf-8") as fh:
        doc = _parse_yaml(fh)
    if cf is not None:
        try:
            safe = _encode(doc)
            cf.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            tmp = cf.with_name(f"{cf.name}.{os.getpid()}.tmp")
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(safe, fh, separators=(",", ":"))
            os.replace(tmp, cf)
        except (OSError, TypeError, ValueError):
            pass  # the cache is a convenience; a read-only home just parses every time
    return doc


# ---------------------------------------------------------------- derived cache
# Values worked out from the data files alone (how a name splits into algorithms, the
# order signature schemes are offered in) are kept the same way. The key covers every
# file the value depends on, so new data always means a new value.
def _stamp(name: str) -> str:
    out = []
    for p in (BUNDLED / name, user_dir() / name):
        try:
            st = os.stat(p)
            out.append(f"{p}|{st.st_size}|{st.st_mtime_ns}")
        except OSError:
            out.append(f"{p}|-")
    return ";".join(out)


def derived_file(kind: str, deps: tuple[str, ...]) -> Path | None:
    if os.environ.get("KVANT_NO_CACHE"):
        return None
    home = os.environ.get("KVANT_HOME")
    if home:
        root = Path(home) / "cache"
    else:
        from kvant import paths

        root = Path(paths.user_dir("cache", APP))
    key = hashlib.sha256("\n".join([__version__, kind, *(_stamp(d) for d in deps)]).encode()).hexdigest()[:32]
    return root / "derived" / f"{kind}-{key}.json"


def derived_read(kind: str, deps: tuple[str, ...]) -> Any:
    cf = derived_file(kind, deps)
    if cf is None:
        return None
    try:
        with cf.open("r", encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def derived_write(kind: str, deps: tuple[str, ...], value: Any) -> None:
    cf = derived_file(kind, deps)
    if cf is None:
        return
    try:
        cf.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        tmp = cf.with_name(f"{cf.name}.{os.getpid()}.tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(value, fh, separators=(",", ":"))
        os.replace(tmp, cf)
    except (OSError, TypeError, ValueError):
        pass  # a convenience, like the parse cache


def _meta_date(doc: Any) -> str:
    if isinstance(doc, dict):
        m = doc.get("meta") or {}
        return str(m.get("updated", ""))
    return ""


def _locate(name: str):
    bundled = BUNDLED.joinpath(name)
    candidate = user_dir() / name
    if candidate.is_file():
        try:
            ud = _read_yaml(candidate)
            bd = _read_yaml(bundled) if bundled.is_file() else None
            if bd is None or _meta_date(ud) >= _meta_date(bd):
                return candidate, ud
        except Exception:  # noqa: BLE001, S110 - a broken user copy, whatever is wrong with it, never blocks a scan  # nosec B110
            pass
    if not bundled.is_file():
        raise DataError(f"data file missing: {name}")
    return bundled, _read_yaml(bundled)


@functools.cache
def load(name: str) -> dict[str, Any]:
    """Load a data file by relative name, e.g. 'algorithms.yaml'."""
    if not name.endswith(".yaml"):
        name += ".yaml"
    _, doc = _locate(name)
    if not isinstance(doc, dict):
        raise DataError(f"{name}: top level must be a mapping")
    return doc


def path_of(name: str) -> str:
    if not name.endswith(".yaml"):
        name += ".yaml"
    p, _ = _locate(name)
    return str(p)


def list_files(sub: str = "") -> list[str]:
    names: set[str] = set()
    base = BUNDLED.joinpath(sub) if sub else BUNDLED
    for item in base.iterdir():
        if item.name.endswith(".yaml"):
            names.add(f"{sub}/{item.name}" if sub else item.name)
    ud = user_dir() / sub if sub else user_dir()
    if ud.is_dir():
        for p in ud.glob("*.yaml"):
            names.add(f"{sub}/{p.name}" if sub else p.name)
    return sorted(names)


def sources() -> dict[str, dict[str, Any]]:
    return load("sources.yaml").get("sources", {})


def source(sid: str) -> dict[str, Any]:
    s = sources().get(sid)
    if s is None:
        raise DataError(f"unknown source id: {sid}")
    return {"id": sid, **s}


def entry_sources(entry: dict[str, Any]) -> list[str]:
    s = entry.get("source")
    if s is None:
        return []
    return [s] if isinstance(s, str) else list(s)


def _entries(doc: dict[str, Any]):
    """Yield (path, entry) for every entry that must carry a source.

    Convention: apart from `meta` (and `sources` in sources.yaml) every top-level
    key holds either a list of entries or a mapping of id -> entry. Fields nested
    inside an entry are covered by the entry's source."""
    for key, val in doc.items():
        if key in ("meta", "sources"):
            continue
        if isinstance(val, list):
            for i, item in enumerate(val):
                yield f"{key}[{i}]", item
        elif isinstance(val, dict):
            for k, v in val.items():
                yield f"{key}.{k}", v
        else:
            yield key, val


def validate(name: str, doc: dict[str, Any] | None = None) -> list[str]:
    """Return a list of problems: entries without a known source, sources
    without url or retrieved date."""
    problems: list[str] = []
    doc = doc if doc is not None else load(name)
    if name.endswith("sources.yaml"):
        for sid, s in (doc.get("sources") or {}).items():
            if not s.get("url"):
                problems.append(f"{name}: source {sid} has no url")
            r = s.get("retrieved")
            if not r:
                problems.append(f"{name}: source {sid} has no retrieved date")
            else:
                try:
                    date.fromisoformat(str(r))
                except ValueError:
                    problems.append(f"{name}: source {sid} retrieved date not ISO: {r}")
        return problems
    known = sources()
    if "meta" not in doc or "updated" not in (doc.get("meta") or {}):
        problems.append(f"{name}: meta.updated missing")
    if (doc.get("meta") or {}).get("source") in known:
        return problems  # the tool's own wording and theme: one source for the whole file
    for path, entry in _entries(doc):
        if not isinstance(entry, dict):
            problems.append(f"{name}: {path} is not an entry mapping")
            continue
        ids = entry_sources(entry)
        if not ids:
            problems.append(f"{name}: {path} has no source")
        for sid in ids:
            if sid not in known:
                problems.append(f"{name}: {path} cites unknown source {sid}")
    return problems


def validate_all() -> list[str]:
    out: list[str] = []
    for sub in ("", "standards", "rules", "registry"):
        try:
            files = list_files(sub)
        except FileNotFoundError:
            continue
        for n in files:
            out.extend(validate(n))
    return out


def _quick_date(name: str) -> str:
    """meta.updated read from the top of a file, without parsing the whole of it.

    The copy that load() would pick is the one whose date is reported: the user's
    copy when it is not older than the bundled one."""
    import re

    found = []
    for path in (user_dir() / name, BUNDLED.joinpath(name)):
        try:
            with path.open("r", encoding="utf-8") as fh:
                head = fh.read(4096)
        except OSError:
            continue
        m = re.search(r"^meta:\s*\n(?:[ \t]+.*\n)*?[ \t]+updated:\s*['\"]?([0-9-]{10})", head, re.M)
        found.append(m.group(1) if m else "")
    if not found:
        return ""
    return found[0] if len(found) == 1 or found[0] >= found[1] else found[1]


def versions() -> dict[str, str]:
    """meta.updated per data file, for reports."""
    v: dict[str, str] = {}
    for sub in ("", "standards", "rules", "registry"):
        try:
            for n in list_files(sub):
                v[n] = _quick_date(n) or _meta_date(load(n))
        except FileNotFoundError:
            continue
    return v


def clear_cache() -> None:
    load.cache_clear()
