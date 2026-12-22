"""Per-user directories.

On Linux these are the XDG base directories, worked out here because the answer is
three environment variables and loading a library to read them costs more than the
rest of start-up put together. Every other system asks platformdirs.
"""

from __future__ import annotations

import os
import sys

_XDG = {"data": ("XDG_DATA_HOME", "~/.local/share"), "config": ("XDG_CONFIG_HOME", "~/.config"),
        "cache": ("XDG_CACHE_HOME", "~/.cache")}


def user_dir(kind: str, app: str) -> str:
    """`kind` is data, config or cache."""
    if sys.platform.startswith("linux") and "ANDROID_DATA" not in os.environ:
        var, fallback = _XDG[kind]
        base = os.environ.get(var, "")
        if not base.strip():
            base = os.path.expanduser(fallback)
        return os.path.join(base, app)
    import platformdirs

    return getattr(platformdirs, f"user_{kind}_dir")(app, appauthor=False)
