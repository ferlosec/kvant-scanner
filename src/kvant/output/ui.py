"""Shared terminal look: thin frames, labelled fields, plain and dim text."""

from __future__ import annotations

from rich import box
from rich.console import Console, RenderableType
from rich.panel import Panel
from rich.text import Text

ACCENT = "default"  # no accent: colour carries a verdict or a severity and nothing else
SOFT = "grey62"
FAINT = "grey39"
MAX_WIDTH = 132


def width(c: Console) -> int:
    return max(40, min(c.width, MAX_WIDTH))


def panel(body: RenderableType, title: str = "", c: Console | None = None, w: int | None = None) -> Panel:
    """A thin panel with a small upper-case title in the accent."""
    head = Text(title, style="bold") if title else None
    return Panel(body, title=head, title_align="left", box=box.SQUARE, border_style=FAINT, padding=(0, 1),
                 width=w or (width(c) if c else None))


def field(t: Text, label: str, value: str, style: str = "") -> Text:
    """Append 'LABEL value' with the label soft and small-caps style."""
    if t.plain:
        t.append("   ")
    t.append(label.upper() + " ", style=SOFT)
    t.append(value, style=style or "bold")
    return t


def key(t: Text, k: str, label: str) -> Text:
    """Append '[k] Label' with the key in the accent."""
    t.append("[", style=FAINT)
    t.append(k, style=f"bold {ACCENT}")
    t.append("] ", style=FAINT)
    t.append(label)
    return t


def when(iso: str) -> str:
    """'2026-12-21T23:33:30+00:00' as '21 Dec 23:33'."""
    from datetime import datetime

    try:
        d = datetime.fromisoformat(iso)
    except ValueError:
        return iso[:16].replace("T", " ")
    return f"{d.day} {d.strftime('%b %H:%M')}"
