"""Where the `kvant` command starts.

Kept apart from the command line module so that the questions with a fixed answer
are answered before anything else is loaded.
"""

from __future__ import annotations

import sys


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if args == ["--version"]:
        from kvant import __version__

        print(f"kvant {__version__}")
        return 0
    from kvant.cli import main as run

    return run(argv)


def run() -> None:
    """The console command. When the work is done the process ends at once: output is flushed and
    the exit handlers run, but the interpreter does not spend time unloading every module first."""
    import os

    try:
        code = main()
    except SystemExit as e:  # argparse leaves this way for --help and for usage errors
        code = e.code if isinstance(e.code, int) else (0 if e.code is None else 1)
        if e.code is not None and not isinstance(e.code, int):
            print(e.code, file=sys.stderr)
    import atexit

    atexit._run_exitfuncs()
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.flush()
        except (OSError, ValueError):
            code = code or 1  # a closed pipe: the output did not arrive
    os._exit(code or 0)
