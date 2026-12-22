"""Safe directory walking and file reading for code, config and artefact scans.

Never follows symlinks out of the root, caps file size and file count, and
never executes or imports anything it reads.
"""

from __future__ import annotations

import fnmatch
import functools
import os
import re
from collections.abc import Iterator
from pathlib import Path

SKIP_DIRS = {".git", ".hg", ".svn", "__pycache__", ".mypy_cache", ".pytest_cache", ".tox", ".ruff_cache",
             ".idea", ".vscode", ".gradle", ".terraform"}
DEFAULT_MAX_FILE = 2 * 1024 * 1024
DEFAULT_MAX_FILES = 200_000


def iter_files(root: Path, max_files: int = DEFAULT_MAX_FILES, include_vendored: bool = True,
               excludes: list[str] | None = None) -> Iterator[Path]:
    root = root.resolve()
    if root.is_file():
        yield root
        return
    n = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        if not include_vendored:
            dirnames[:] = [d for d in dirnames if d not in ("node_modules", "vendor", "third_party", ".venv", "venv")]
        for fn in sorted(filenames):
            p = Path(dirpath) / fn
            if p.is_symlink():
                try:
                    p.resolve().relative_to(root)
                except (ValueError, OSError):
                    continue
            rel = p.relative_to(root).as_posix()
            if excludes and any(fnmatch.fnmatch(rel, e) for e in excludes):
                continue
            n += 1
            if n > max_files:
                return
            yield p


def read_text(p: Path, max_bytes: int = DEFAULT_MAX_FILE) -> str | None:
    try:
        if p.stat().st_size > max_bytes:
            return None
        data = p.read_bytes()
    except OSError:
        return None
    if b"\x00" in data[:8192]:
        return None
    return data.decode("utf-8", errors="replace")


def read_bytes(p: Path, max_bytes: int) -> bytes | None:
    try:
        if p.stat().st_size > max_bytes:
            return None
        return p.read_bytes()
    except OSError:
        return None


_SECRETISH = re.compile(r"""(['"])([A-Za-z0-9+/=_-]{32,})\1""")
_PEM = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|$)", re.S)


@functools.cache
def _public_patterns() -> list[re.Pattern]:
    from kvant import datastore

    return [re.compile(e["match"]) for e in datastore.load("context.yaml").get("evidence_unmasked", [])]


def _public(literal: str) -> bool:
    return any(p.match(literal) for p in _public_patterns())


def sanitise_line(line: str, limit: int = 200) -> str:
    """One line of source for evidence. Long string literals that could be
    keys or tokens are masked; private key blocks are removed."""
    s = _PEM.sub("[private key removed]", line)
    s = _SECRETISH.sub(lambda m: m.group(0) if _public(m.group(2)) else
                       f"{m.group(1)}[masked {len(m.group(2))} chars]{m.group(1)}", s)
    s = s.strip()
    return s if len(s) <= limit else s[:limit] + "..."
