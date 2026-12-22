"""Per-phase timer for `KVANT_TIMING`.

Off unless the environment variable is set, and then it costs one clock read per
mark. `KVANT_TIMING=1` prints one JSON line to standard error when the process
ends; any other value is a file the line is appended to. A parent process can
pass the moment it started this one in `KVANT_T0_NS` (wall clock, nanoseconds),
which adds the interpreter's own start-up as the first phase.
"""

from __future__ import annotations

import os
import time

ON = bool(os.environ.get("KVANT_TIMING"))
_marks: list[tuple[str, int]] = []
_seen: set[str] = set()


def mark(name: str, once: bool = True) -> None:
    """The phase called `name` ends now."""
    if not ON or (once and name in _seen):
        return
    _seen.add(name)
    _marks.append((name, time.time_ns()))


def phases() -> list[dict]:
    out = []
    try:
        prev = int(os.environ.get("KVANT_T0_NS", "") or 0)
    except ValueError:
        prev = 0
    start = prev
    for name, t in _marks:
        if prev:
            out.append({"phase": name, "ms": round((t - prev) / 1e6, 2), "at_ms": round((t - start) / 1e6, 2)})
        prev = t
        start = start or t
    return out


def report() -> None:
    if not ON or not _marks:
        return
    import json
    import sys

    line = json.dumps({"phases": phases()})
    dest = os.environ.get("KVANT_TIMING", "1")
    if dest == "1":
        print(line, file=sys.stderr)
    else:
        with open(dest, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")


mark("interpreter and package")
