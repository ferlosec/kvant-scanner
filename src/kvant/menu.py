"""The interactive menu: kvant with no arguments in a terminal.

One prompt, kvant>, takes a menu key. Each option asks only what it needs on a short
prompt (host>, domain>, path>, result>), runs, shows the result and comes back.
Ctrl-C or an empty answer goes back to the menu; q quits.
"""

from __future__ import annotations

import contextlib
import threading
import webbrowser
from pathlib import Path

from rich.console import Console
from rich.text import Text

with contextlib.suppress(ImportError):  # line editing and history where available
    import readline  # noqa: F401

OPTIONS = (
    ("1", "Check a website", "every TLS and SSH service on one host or URL"),
    ("2", "Map a domain", "subdomains from certificate transparency and DNS, each one checked"),
    ("3", "Check code", "a folder or a git repository"),
    ("4", "Recent results", "open, export or compare past scans"),
)
FOOTER = (("u", "Update"), ("w", "Web console"), ("h", "Help"), ("q", "Quit"))
QUIT = ("q", "quit", "exit")
SOFT = "grey62"
GREY_PROMPT = True


class Back(Exception):
    pass


class Quit(Exception):
    pass


def read_line(prompt: str) -> str:
    return input(prompt)


def _prompt(name: str) -> str:
    """The prompt in grey. \\001 and \\002 tell readline the colour codes take no room."""
    if not GREY_PROMPT:
        return f"{name}> "
    return f"\001\033[38;5;245m\002{name}> \001\033[0m\002"


def ask(name: str) -> str:
    try:
        value = read_line(_prompt(name)).strip()
    except KeyboardInterrupt:
        print()
        raise Back from None
    except EOFError:
        raise Quit from None
    if value.lower() in QUIT:
        raise Quit
    return value


def status(c: Console) -> None:
    """One panel: how fresh the data is and what was scanned last."""
    from kvant import datastore, history, standards
    from kvant.output import ui

    line = Text()
    try:
        ui.field(line, "data", max(datastore.versions().values()))
        ui.field(line, "standards", str(len(standards.catalogue()[0])))
        ui.field(line, "client profiles", str(len(datastore.load("clients.yaml").get("tls", {}))))
        rows = history.listing(None, limit=1000)
    except Exception:  # noqa: BLE001 - the menu still opens when data or history cannot be read
        return
    ui.field(line, "scans", str(len(rows)))
    body = Text()
    body.append_text(line)
    if rows:
        last = Text()
        ui.field(last, "last", " ".join(rows[0]["targets"]))
        if rows[0]["score"] is not None:
            ui.field(last, "score", f"{rows[0]['score']:.0f}")
        last.append("   " + ui.when(rows[0]["started"]), style=ui.SOFT)
        body.append("\n")
        body.append_text(last)
    c.print(ui.panel(body, "status", c))
    c.print()


def show_menu(c: Console) -> None:
    from rich.table import Table

    from kvant.output import ui

    grid = Table.grid(padding=(0, 3))
    grid.add_column(no_wrap=True)
    grid.add_column(style=ui.SOFT)
    for k, label, what in OPTIONS:
        grid.add_row(ui.key(Text("  "), k, label), what)
    c.print(grid)
    c.print()
    t = Text("  ")
    for i, (k, label) in enumerate(FOOTER):
        if i:
            t.append("    ")
        ui.key(t, k, label)
    c.print(t)
    c.print()


HELP = (
    ("kvant example.com", "check every TLS and SSH service on a host or URL"),
    ("kvant map example.com", "subdomains from certificate transparency and DNS, then each one checked"),
    ("kvant code ./repo", "check a folder or a git repository"),
    ("kvant --scope scope.yml", "everything a scope file allows"),
    ("kvant history", "recorded scans; show, export or compare them"),
    ("kvant web", "web console on 127.0.0.1"),
    ("kvant update", "refresh algorithms, groups, client profiles, standards and probes"),
    ("kvant -h", "every command and option"),
)


class Session:
    def __init__(self, c: Console, *, verbose: int = 0) -> None:
        self.c, self.verbose = c, verbose
        self.web: threading.Thread | None = None

    # ------------------------------------------------------------ options
    def check_site(self) -> None:
        host = ask("host")
        if not host:
            raise Back
        self._run([host])

    def map_domain(self) -> None:
        domain = ask("domain").lower().strip(".")
        if not domain:
            raise Back
        if "/" in domain or ":" in domain:
            self.c.print(Text("A domain name only, such as example.com.", style=SOFT))
            raise Back
        self._run([domain], discover=True)

    def check_code(self) -> None:
        path = ask("path")
        if not path:
            raise Back
        if not (path.startswith(("http://", "https://", "git@", "ssh://")) or Path(path).expanduser().exists()):
            self.c.print(Text(f"Not found: {path}", style=SOFT))
            raise Back
        self._run([str(Path(path).expanduser()) if not path.startswith(("http", "git@", "ssh://")) else path])

    def recent(self) -> None:
        from kvant import history

        rows = history.listing(None)[:20]
        if not rows:
            self.c.print(Text("No recorded scans yet.", style=SOFT))
            self.c.print()
            return
        for row in rows:
            score = "-" if row["score"] is None else f"{row['score']:.0f}"
            self.c.print(Text.assemble(f"  [{row['id']}] ", (row["started"][:16].replace("T", " "), SOFT),
                                       f"  {score:>3}  ", " ".join(row["targets"])))
        from kvant.output import ui

        t = Text("  ")
        for i, (k, label) in enumerate((("id", "Open"), ("e id", "Export"), ("c id id", "Compare"))):
            if i:
                t.append("    ")
            ui.key(t, k, label)
        self.c.print(t)
        self.c.print()
        while True:
            line = ask("result")
            if not line:
                return
            self._result_command(line.split())

    def _result_command(self, parts: list[str]) -> None:
        from kvant import history
        from kvant.output import terminal

        try:
            if parts[0].isdigit():
                terminal.summary(self.c, history.get(int(parts[0])), self.verbose)
            elif parts[0] == "e" and len(parts) >= 2 and parts[1].isdigit():
                from kvant.cli import write_outputs

                fmts = parts[2].split(",") if len(parts) > 2 else ["json", "html", "cbom"]
                files = write_outputs(history.get(int(parts[1])), fmts, Path("kvant-out"))
                self.c.print(Text("Saved " + ", ".join(str(f) for f in files)))
            elif parts[0] == "c" and len(parts) == 3 and parts[1].isdigit() and parts[2].isdigit():
                d = history.diff(history.get(int(parts[1])), history.get(int(parts[2])))
                terminal.diff(self.c, d)
            else:
                self.c.print(Text("Give an id, e id, or c id id.", style=SOFT))
        except (KeyError, ValueError) as e:
            self.c.print(Text(str(e), style=SOFT))
        self.c.print()

    def update(self) -> None:
        from kvant import update

        update.run(registries_only=False)
        self.c.print()

    def web_console(self) -> None:
        from kvant.web import app

        url = app.existing_console()
        if url is None:
            port = app.free_port()
            url = f"http://127.0.0.1:{port}/"
            self.web = threading.Thread(target=app.serve, args=("127.0.0.1", port, None), kwargs={"quiet": True},
                                        daemon=True)
            self.web.start()
            app.wait_ready(port)
        self.c.print(Text(f"Web console {url}"))
        with contextlib.suppress(Exception):
            webbrowser.open(url)
        self.c.print()

    def help(self) -> None:
        width = max(len(cmd) for cmd, _ in HELP)
        for cmd, what in HELP:
            self.c.print(Text.assemble(f"  {cmd:<{width}}  ", (what, SOFT)))
        self.c.print()

    # ------------------------------------------------------------ scan
    def _run(self, targets: list[str], discover: bool = False) -> None:
        from kvant.cli import run_scan

        try:
            r = run_scan(targets, self.c, discover=discover, verbose=self.verbose)
            if r is not None:
                from kvant.output import terminal

                terminal.footer(self.c, [], r.settings.get("scan_id"))
        except KeyboardInterrupt:
            self.c.print(Text("Stopped.", style=SOFT))
        self.c.print()

    def loop(self) -> int:
        actions = {"1": self.check_site, "2": self.map_domain, "3": self.check_code, "4": self.recent,
                   "u": self.update, "w": self.web_console, "h": self.help}
        show_menu(self.c)
        while True:
            try:
                key = ask("kvant").lower()
                if not key:
                    continue
                if key in ("m", "menu"):
                    show_menu(self.c)
                    continue
                action = actions.get(key)
                if action is None:
                    self.c.print(Text("Choose 1, 2, 3, 4, u, w, h or q.", style=SOFT))
                    continue
                action()
                show_menu(self.c)
            except Back:
                show_menu(self.c)
            except Quit:
                return 0


def run(c: Console, verbose: int = 0) -> int:
    from kvant.output import terminal

    terminal.banner(c)
    terminal.first_run_notice(c)
    status(c)
    return Session(c, verbose=verbose).loop()
