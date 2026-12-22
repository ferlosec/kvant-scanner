"""Terminal output: the banner, live progress, and the scan as framed sections.

Sections, in order: Scan, Services (an evidence block under each row), Domain, Code,
Not probed, Clients, Readiness, Deadlines, Findings, Summary, then the footer. Every
word comes from data/strings.yaml. Colour carries a verdict or a severity and nothing
else; secondary text is dim. Nothing is cut: every line wraps at a space. With --plain
the same content is printed with ASCII frames, no colour and no live progress.
"""

from __future__ import annotations

import os

from rich import box
from rich.console import Console, Group
from rich.padding import Padding
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from kvant import __version__, present, view
from kvant import strings as S
from kvant.model import ScanResult
from kvant.output import ui

t = S.t

# smslant wordmark, written out (no figlet at run time).
WORDMARK = (
    r"   __ ___   _____   _  ________",
    r"  / //_/ | / / _ | / |/ /_  __/",
    r" / ,<  | |/ / __ |/    / / /   ",
    r"/_/|_| |___/_/ |_/_/|_/ /_/    ",
)
K_END = (8, 8, 7, 6)  # where the K ends on each row
ACCENT = ui.ACCENT
TAGLINE = "Post-Quantum Cryptography Scanner"
SOFT, FAINT = ui.SOFT, ui.FAINT


def banner_lines(version: str = __version__, width: int = 200) -> list[Text]:
    """The wordmark with the tagline beside it, or under it when the terminal is narrow."""
    side = [(TAGLINE, "bold"), (f"Benjamin Ferlauto, v{version}", "grey62")]
    beside = width >= len(WORDMARK[0]) + 3 + max(len(x) for x, _ in side)
    out = []
    for i, row in enumerate(WORDMARK):
        t = Text()
        t.append(row[:K_END[i]], style=f"bold {ACCENT}")
        t.append(row[K_END[i]:], style="bold")
        if beside and i >= 2:
            t.append("   ")
            t.append(*side[i - 2])
        out.append(t)
    if not beside:
        out.extend(Text(x, style=st) for x, st in side)
    return out


def tone(colour: str) -> str:
    """The rich style of a status token (green, yellow, red, grey); '' for none."""
    return "" if colour in ("", "none") else S.status_hex(colour)


def console(no_color: bool = False, stderr: bool = False, plain: bool = False) -> Console:
    c = Console(stderr=stderr, no_color=no_color or plain or bool(os.environ.get("NO_COLOR")), highlight=False,
                soft_wrap=False, emoji=False)
    c.plain = plain or not c.is_terminal or c.encoding.lower() not in ("utf-8", "utf8")  # type: ignore[attr-defined]
    return c


def is_plain(c: Console) -> bool:
    return bool(getattr(c, "plain", False))


def banner(c: Console) -> None:
    c.print()
    for line in banner_lines(width=c.width):
        c.print(line, highlight=False)
    c.print()


def first_run_notice(c: Console) -> None:
    from kvant import config

    marker = config.config_dir() / ".notice-shown"
    if marker.exists():
        return
    c.print(Text(t("notice"), style="bold"))
    c.print()
    try:
        marker.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        marker.write_text("1\n", encoding="utf-8")
    except OSError:
        pass


split_checked = view.split_checked


# ---------------------------------------------------------------- pieces
def mark(v: dict) -> Text:
    """A verdict or severity label in its status colour."""
    return Text(v["label"], style=tone(v["colour"]))


def section(c: Console, body, title: str) -> Panel:
    """A thin frame with the section title in its border."""
    return Panel(body, title=Text(title, style="bold"), title_align="left",
                 box=box.ASCII if is_plain(c) else box.SQUARE, border_style=FAINT, padding=(0, 1), width=ui.width(c))


def bar(value: float | None, width: int, plain: bool) -> Text:
    """A plain bar: filled to the value, a dim track after it."""
    full, empty = ("#", "-") if plain else ("\u2588", "\u2591")
    n = 0 if value is None else max(0, min(width, round(width * value / 100)))  # value: a percentage
    out = Text(full * n)
    out.append(empty * (width - n), style=FAINT)
    return out


def _num(v) -> str:
    return "-" if v is None else f"{v:.0f}"


def _breakable(name: str, width: int) -> str:
    """A host or address name with line breaks after dots and before the port, so it never splits mid-label."""
    if len(name) <= width:
        return name
    parts, line, lines = name.replace(":", "\x00:").replace(".", ".\x00").split("\x00"), "", []
    for p in parts:
        if line and len(line) + len(p) > width:
            lines.append(line)
            line = ""
        line += p
    return "\n".join([*lines, line])


class Progress:
    """Live progress: one spinner line per asset being checked, replaced by its row when done.

    Off for --plain, -q and when output is not a terminal; the pipeline's callbacks then do nothing."""

    def __init__(self, c: Console, enabled: bool = True, verbose: int = 0) -> None:
        self.c, self.verbose = c, verbose
        self.enabled = enabled and c.is_terminal and not is_plain(c)
        self.active: dict[str, tuple[str, float]] = {}
        self.done: list[Text] = []
        self.count = 0
        self.live = None

    def __enter__(self) -> Progress:
        if self.enabled:
            from rich.live import Live

            self.live = Live(get_renderable=self._render, console=self.c, refresh_per_second=10, transient=True)
            self.live.start()
        return self

    def __exit__(self, *exc) -> None:
        if self.live is not None:
            self.live.stop()
            self.live = None

    def log(self, line: str) -> None:
        if self.verbose and self.live is not None:
            self.live.console.print(Text(line.strip(), style=SOFT))
        elif self.verbose:
            self.c.print(Text(line.strip(), style=SOFT))

    def __call__(self, event: str, key: str, what: str, assets=(), findings=()) -> None:
        import time

        if event == "start":
            self.active[key] = (what, time.monotonic())
            return
        self.active.pop(key, None)
        for a in assets:
            self.count += 1
            self.done.append(self._row(a, [f for f in findings if f.asset_id == a.id]))

    def _row(self, a, fs) -> Text:
        row = Text("  ")
        if a.type in view.NETWORK and (fs or a.verdict != "unknown"):
            vid = present.kx(a, fs)
            label = S.label("key_exchange", vid)
            row.append(label, style=tone(S.colour("key_exchange", vid)))
        else:
            row.append(S.t("progress.not_checked") if not fs else S.t("progress.done"), style=SOFT)
        row.append(f"  {a.name}")
        neg, _ = view.key_exchange(a, fs)
        if neg:
            row.append(f"  {neg}", style=SOFT)
        return row

    def _render(self):
        import time

        from rich.spinner import Spinner

        room = max(4, self.c.height - 4)
        active = list(self.active.items())
        shown = active[: max(1, room // 2)]
        rows: list = list(self.done[-max(1, room - len(shown) - 1):])
        grid = Table.grid(padding=(0, 1))
        now = time.monotonic()
        for key, (what, t0) in shown:
            grid.add_row(Text(" "), Spinner("line" if is_plain(self.c) else "dots"), Text(key),
                         Text(f"{what}  {now - t0:.0f}s", style=SOFT))
        rows.append(grid)
        more = len(active) - len(shown)
        tail = Text("  " + S.t("progress.count", n=self.count), style=SOFT)
        if more > 0:
            tail.append("  " + S.t("progress.more", n=more), style=SOFT)
        rows.append(tail)
        return Group(*rows)


# ---------------------------------------------------------------- sections
def _scan(c: Console, m: dict) -> Panel:
    line = Text()
    for i, part in enumerate(m["scan"]):
        if i:
            line.append("   ")
        line.append(part, style="bold" if i == 0 else "")
    return section(c, line, t("sections.scan"))


def _pack(pieces: list[Text], width: int, sep: str = "      ") -> Text:
    """Pieces laid out on as many lines as they need; a piece is never split."""
    out, used = Text(), 0
    for p in pieces:
        if used and used + len(sep) + len(p.plain) > width:
            out.append("\n")
            used = 0
        elif used:
            out.append(sep)
            used += len(sep)
        out.append_text(p)
        used += len(p.plain)
    return out


def _evidence(groups: list[dict], width: int) -> Table:
    g = Table.grid(padding=(0, 2))
    g.add_column(no_wrap=True, width=14)
    g.add_column(ratio=1)
    room = max(20, width - 16)
    for grp in groups:
        if grp["verdict"]:
            g.add_row(Text(grp["title"]), mark(grp["verdict"]))
        inline: list[Text] = []
        first = ""
        for r in grp["rows"]:
            if r["inline"]:
                if inline:
                    inline.append(Text.assemble((r["label"] + "  ", SOFT), r["value"]))
                else:
                    first = r["label"]
                    inline.append(Text(r["value"]))
                continue
            if inline:
                g.add_row(Text("  " + first, style=SOFT), _pack(inline, room))
                inline = []
            g.add_row(Text("  " + r["label"], style=SOFT), Text(r["value"]))
        if inline:
            g.add_row(Text("  " + first, style=SOFT), _pack(inline, room))
        if grp.get("cells"):
            g.add_row(Text(grp["title"]), _pack([Text.assemble(x["address"] + " ", (x["verdict"]["label"],
                                                                                    tone(x["verdict"]["colour"])))
                                                 for x in grp["cells"]], room, "   "))
    return g


def _services(c: Console, m: dict, brief: bool) -> Panel | None:
    rows = m["services"]
    if not rows:
        return None
    inner = ui.width(c) - 4
    cols = ("verdict", "score", "service", "negotiated", "preferred", "fallback", "auth", "addresses")
    head = {k: t(f"columns.{k}") for k in cols}
    wide = {k: max(len(head[k]), *(len(str(r[k]["label"] if isinstance(r[k], dict) else _num(r[k]) if k == "score"
                                               else r[k])) for r in rows)) for k in cols if k != "service"}
    wide["verdict"] = max(len(head["verdict"]), *(max(len(p) for p in r["verdict"]["label"].split(", ")) + 1
                                                  for r in rows))
    wide["auth"] = max(len(head["auth"]), *(max(len(p) for p in r["auth"]["label"].split()) for r in rows))
    if not any(r["addresses"] for r in rows):
        cols = cols[:-1]
    need = max(len(r["name"]) for r in rows)
    rest: tuple = ()
    if sum(wide[k] for k in cols if k != "service") + len(cols) - 1 + min(need, 14) > inner:
        # too narrow for one row: verdict, score and service on the first line, the rest packed under it
        cols, rest = cols[:3], cols[3:]
    gap = 2 if sum(wide[k] for k in cols if k != "service") + 2 * (len(cols) - 1) + need <= inner else 1
    fixed = sum(wide[k] for k in cols if k != "service") + gap * (len(cols) - 1)
    wide["service"] = max(12, min(need, inner - fixed))

    def line() -> Table:
        g = Table.grid(padding=(0, gap, 0, 0), pad_edge=False)
        for k in cols:
            g.add_column(width=wide[k], justify="right" if k == "score" else "left")
        return g

    out: list = []
    h = line()
    h.add_row(*[Text(head[k], style=SOFT) for k in cols])
    out.append(h)
    for i, r in enumerate(rows):
        g = line()
        cells = {"verdict": mark(r["verdict"]), "score": Text(_num(r["score"])),
                 "service": Text(_breakable(r["name"], wide["service"]), style="bold"),
                 "negotiated": Text(r["negotiated"]), "preferred": Text(r["preferred"]),
                 "fallback": Text(r["fallback"]), "auth": mark(r["auth"]), "addresses": Text(r["addresses"])}
        g.add_row(*[cells[k] for k in cols])
        out.append(g)
        if rest and (brief or not r["evidence"]):
            parts = [Text.assemble((head[k].lower() + " ", SOFT), cells[k]) for k in rest if cells[k].plain]
            out.append(Padding(_pack(parts, inner - 2), (0, 0, 0, 2)))
        if not brief and r["evidence"]:
            out.append(Padding(_evidence(r["evidence"], inner - 2), (0, 0, 0 if i == len(rows) - 1 else 1, 2)))
    return section(c, Group(*out), t("sections.services"))


def _domain(c: Console, m: dict) -> Panel | None:
    if not m["domain"]:
        return None
    g = Table.grid(padding=(0, 2))
    g.add_column(no_wrap=True)
    g.add_column(no_wrap=True)
    g.add_column(ratio=1)
    for d in m["domain"]:
        for i, r in enumerate(d["rows"]):
            val = Text(r["value"])
            if r["severity"]:
                val.append("  ")
                val.append_text(mark(r["severity"]))
            g.add_row(Text(d["name"] if i == 0 else "", style="bold"), Text(r["label"], style=SOFT), val)
    return section(c, g, t("sections.domain"))


def _code(c: Console, m: dict, verbose: int) -> Panel | None:
    rows = m["code"]
    if not rows:
        return None
    limit = len(rows) if verbose else 20
    g = Table.grid(padding=(0, 2))
    g.add_column(no_wrap=True)
    g.add_column(ratio=2)
    g.add_column(ratio=3)
    g.add_row(*[Text(t(f"columns.{k}"), style=SOFT) for k in ("severity", "file", "finding")])
    for r in rows[:limit]:
        g.add_row(mark(r["severity"]), Text(r["where"]), Text(r["title"]))
    body: list = [g]
    if len(rows) > limit:
        body.append(Text(t("findings.more", n=len(rows) - limit), style=SOFT))
    return section(c, Group(*body), t("sections.code"))


def _not_probed(c: Console, m: dict) -> Panel | None:
    if not m["not_probed"]:
        return None
    return section(c, Group(*[Text(x) for x in m["not_probed"]]), t("sections.not_probed"))


def _clients(c: Console, m: dict) -> Panel | None:
    cl = m["clients"]
    if not cl["rows"]:
        return None
    names = [col["name"] for col in cl["columns"]]
    wide = min(max(len(r["name"]) for r in cl["rows"]), max(12, ui.width(c) // 3))
    g = Table.grid(padding=(0, 2))
    g.add_column(width=wide)
    g.add_column(ratio=1)
    for r in cl["rows"]:
        got: dict[tuple[str, str], list[str]] = {}
        for name, cell in zip(names, r["cells"], strict=True):
            got.setdefault((cell["value"], cell["colour"]), []).append(name)
        line = Text()
        for (value, colour), who in got.items():
            if line.plain:
                line.append("   ")
            line.append(value, style=tone(colour))
            line.append("\u00a0" + ",\u00a0".join(who), style=SOFT)
        g.add_row(Text(_breakable(r["name"], wide)), line)
    return section(c, g, t("sections.clients"))


def _readiness(c: Console, m: dict) -> Panel:
    rd = m["readiness"]
    head = Text(rd["text"], style="bold")
    if rd["score"] is not None:
        head.append("   " + t("readiness.grade", grade=rd["grade"]), style=SOFT)
        head.append("   " + t("readiness.requirements", n=rd["met"], m=rd["total"], p=rd["part"]), style=SOFT)
        if rd["scored"] is not None and rd["assets"]:
            head.append("   " + t("readiness.scored", n=rd["scored"], m=rd["assets"]), style=SOFT)
    g = Table.grid(padding=(0, 2))
    g.add_column(no_wrap=True)
    g.add_column(justify="right", no_wrap=True)
    g.add_column(no_wrap=True)
    width = max(10, min(30, ui.width(c) - 60))
    g.add_column(no_wrap=True)
    for s in rd["subscores"]:
        g.add_row(Text(s["name"]), Text(_num(s["score"])), bar(s["pct"], width, is_plain(c)),
                  Text(f"{s['met']}/{s['total']}", style=SOFT))
    if rd["standards"]:
        g.add_row(Text(""), Text(""), Text(""), Text(""))
        g.add_row(Text(t("sections.standards_met"), style=SOFT), Text(""), Text(""), Text(""))
        for s in rd["standards"]:
            g.add_row(Text(s["name"]), Text(_num(s["score"])), bar(s["pct"], width, is_plain(c)),
                      Text(f"{s['met']}/{s['total']}", style=SOFT))
    return section(c, Group(head, g) if rd["subscores"] else head, t("sections.readiness"))


def _deadlines(c: Console, m: dict) -> Panel:
    rows = m["deadlines"]
    if not rows:
        return section(c, Text(t("deadlines.none"), style=SOFT), t("sections.deadlines"))
    g = Table.grid(padding=(0, 3))
    g.add_column()
    g.add_column(no_wrap=True)
    g.add_column(no_wrap=True, justify="right")
    g.add_column(no_wrap=True, justify="right")
    g.add_row(*[Text(t(f"columns.{k}"), style=SOFT) for k in ("standard", "date", "left", "services")])
    for d in rows:
        g.add_row(Text(d["name"]), Text(d["date"]), Text(d["when"]), Text(str(d["services"])))
    return section(c, g, t("sections.deadlines"))


def _findings(c: Console, m: dict) -> Panel:
    rows = m["findings"]
    if not rows:
        return section(c, Text(t("findings.none"), style=SOFT), t("sections.findings"))
    wide = max(len(r["severity"]["label"]) for r in rows)
    g = Table.grid(padding=(0, 2))
    g.add_column(width=wide)
    g.add_column(ratio=1)
    for r in rows:
        head = Text(r["id"], style="bold")
        head.append("  " + r["title"])
        g.add_row(mark(r["severity"]), head)
        g.add_row(Text(""), Text(f"{r['seen']}. {r['why']}", style=SOFT))
    return section(c, g, t("sections.findings"))


def _summary(c: Console, m: dict) -> Panel | None:
    if not m["summary"]:
        return None
    return section(c, Text(" ".join(m["summary"])), t("sections.summary"))


def summary(c: Console, r: ScanResult, verbose: int = 0, brief: bool = False) -> None:
    """The whole result, section by section."""
    m = present.scan(r, info=verbose > 0)
    for part in (_scan(c, m), _services(c, m, brief), _domain(c, m), _code(c, m, verbose), _not_probed(c, m),
                 _clients(c, m), _readiness(c, m), _deadlines(c, m), _findings(c, m), _summary(c, m)):
        if part is not None:
            c.print(part)


def footer(c: Console, files: list | None = None, scan_id: int | None = None) -> None:
    """Where the result went and how to open it."""
    g = Table.grid(padding=(0, 2))
    g.width = ui.width(c)
    g.add_column(no_wrap=True)
    g.add_column(overflow="fold", ratio=1)
    if scan_id is not None:
        g.add_row(Text(t("footer.saved"), style=SOFT), Text(t("footer.saved_text", id=scan_id)))
    for f in files or []:
        g.add_row(Text(t("footer.file"), style=SOFT), Text(str(f)))
    js = next((f for f in files or [] if str(f).endswith(".json") and "cbom" not in str(f)), None)
    cmd = f"{t('footer.web')} --result {js}" if scan_id is None and js else t("footer.web") if scan_id is not None else ""
    g.add_row(Text(t("footer.open"), style=SOFT),
              Text.assemble((cmd, "bold"), "   " if cmd else "", (t("footer.explain"), "bold")))
    if g.row_count:
        c.print(g)


def diff(c: Console, d: dict) -> None:
    """Two scans compared: the score change, then what regressed, is new, improved or was removed."""
    head = Text(f"{t('columns.score')} {_num(d.get('score_old'))} > {_num(d.get('score_new'))}", style="bold")
    rows: list = [head]
    kinds = ("regressed", "new", "improved", "removed")
    if not any(d.get(k) for k in kinds):
        rows.append(Text(t("diff.same"), style=SOFT))
    for k in kinds:
        items = d.get(k) or []
        if not items:
            continue
        rows.append(Text(f"{t('diff.' + k)} {len(items)}", style=SOFT))
        for x in items:
            rows.append(Text("  " + x["title"]))
    c.print(section(c, Group(*rows), t("diff.title")))


def gate(c: Console, outcome: str, fails: list[str], open_q: list[str], what: str) -> None:
    """The pass, fail or not-determined line for --require and --fail-below, with every reason."""
    colour = "green" if outcome == "pass" else "red" if outcome == "fail" else "grey"
    head = Text(t(f"gate.{outcome}"), style=f"bold {tone(colour)}")
    head.append(f"  {what}", style="bold")
    rows: list = [head]
    for label, items in ((t("gate.fail"), fails), (t("gate.inconclusive"), open_q)):
        for x in items:
            line = Text(f"{label}  ", style=SOFT)
            line.append(x)
            rows.append(line)
    c.print(section(c, Group(*rows), t("gate.title")))
