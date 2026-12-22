"""Safe archive handling: no path traversal, no links or device files, size
and count caps. Used for container layers and downloaded archives."""

from __future__ import annotations

import posixpath
import tarfile
from collections.abc import Callable
from pathlib import Path, PurePosixPath


class ArchiveLimit(Exception):
    pass


def safe_name(name: str) -> str | None:
    """Normalise an archive member name; None if it would escape the root."""
    n = name.replace("\\", "/")
    n = posixpath.normpath("/" + n).lstrip("/")
    if not n or n == "." or n.startswith("../") or "/../" in n:
        return None
    if any(part in ("..",) for part in PurePosixPath(n).parts):
        return None
    return n


def iter_regular(tf: tarfile.TarFile, max_member: int, max_total: int, max_members: int = 500_000):
    """Yield (normalised name, member, reader) for regular files within limits.
    Whiteout entries are yielded with reader None so callers can apply them."""
    total = 0
    count = 0
    for m in tf:
        count += 1
        if count > max_members:
            raise ArchiveLimit("too many archive members")
        name = safe_name(m.name)
        if name is None:
            continue
        base = posixpath.basename(name)
        if base.startswith(".wh."):
            yield name, m, None
            continue
        if not m.isreg():
            continue
        if m.size > max_member:
            continue
        total += m.size
        if total > max_total:
            raise ArchiveLimit("archive larger than the processing limit")
        yield name, m, tf.extractfile(m)


def extract_selected(tf: tarfile.TarFile, dest: Path, want: Callable[[str], bool], max_member: int,
                     max_total: int) -> list[str]:
    """Write wanted regular files under dest. Returns written names."""
    dest = dest.resolve()
    written = []
    for name, _m, reader in iter_regular(tf, max_member, max_total):
        if reader is None:
            target = dest / posixpath.dirname(name) / posixpath.basename(name)[4:]
            if target.resolve().is_relative_to(dest) and target.is_file():
                target.unlink()
            continue
        if not want(name):
            continue
        target = (dest / name).resolve()
        if not target.is_relative_to(dest):
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("wb") as fh:
            fh.write(reader.read(max_member))
        written.append(name)
    return written
