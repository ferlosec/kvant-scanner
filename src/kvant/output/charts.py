"""SVG drawn from scan data, the mark, and the theme stylesheet.

Charts carry classes, not colours: `s-green`, `s-yellow`, `s-red`, `s-grey` for
the four status tokens and `track` for the rest, so one stylesheet themes them.
The badge stands alone and carries its own two tones from data/theme.yaml."""

from __future__ import annotations

import math
from html import escape

from kvant import strings as S

# The mark: a K on a 24 by 24 grid, 2 px strokes with square ends. One vertical stroke and two
# diagonals; the upper diagonal is broken by a 4 px gap.
MARK_PATH = "M7 3v18M8 12l2.5-2.5M13.33 6.67L17 3M8 12l9 9"


def mark(size: int = 16, colour: str = "currentColor", label: str = "") -> str:
    """The mark as inline SVG, drawn in the text colour unless one is given."""
    aria = f'role="img" aria-label="{escape(label)}"' if label else 'aria-hidden="true"'
    return (f'<svg xmlns="http://www.w3.org/2000/svg" class="mark" width="{size}" height="{size}" viewBox="0 0 24 24" '
            f'{aria}><path d="{MARK_PATH}" fill="none" stroke="{colour}" stroke-width="2"/></svg>')


def _rgba(hex_colour: str, alpha_pct: int) -> str:
    h = hex_colour.lstrip("#")
    r, g, b = (int(h[i:i + 2], 16) for i in (0, 2, 4))
    return f"rgba({r},{g},{b},{alpha_pct / 100:g})"


def theme_vars(mode: str) -> str:
    """The CSS custom properties of one theme, from data/theme.yaml."""
    th = S.theme()
    tok = th["tokens"][mode]
    out = [f"--{k}:{v}" for k, v in tok.items()]
    for k in ("green", "yellow", "red", "grey"):
        out.append(f"--{k}-fill:{_rgba(tok[k], th['status']['fill-alpha'])}")
        out.append(f"--{k}-line:{_rgba(tok[k], th['status']['border-alpha'])}")
    return ";".join(out)


def theme_css() -> str:
    """The theme stylesheet: tokens for both themes, type and spacing, as custom properties."""
    th = S.theme()
    ty, sp = th["type"], th["space"]
    other = "light" if th["default"] == "dark" else "dark"
    base = (f"--ui:'{ty['ui']}',system-ui,sans-serif;--mono:'{ty['mono']}',ui-monospace,monospace;"
            f"--fs:{ty['body']}px;--fs-table:{ty['table']}px;--fs-label:{ty['label']}px;--fs-h:{ty['heading']}px;"
            f"--track:{ty['label-tracking']}em;--lh:{ty['line-height']};--g:{sp['grid']}px;--pad:{sp['card-padding']}px;"
            f"--radius:{sp['radius']}px;--row:{sp['row']}px;--side:{sp['sidebar']}px")
    return (f":root{{{base};{theme_vars(th['default'])}}}\n"
            f":root[data-theme={other}]{{{theme_vars(other)}}}\n"
            f":root[data-theme={th['default']}]{{{theme_vars(th['default'])}}}\n")


# ---------------------------------------------------------------- charts
def _polar(cx: float, cy: float, r: float, deg: float) -> tuple[float, float]:
    a = math.radians(deg - 90)
    return cx + r * math.cos(a), cy + r * math.sin(a)


def _arc(cx: float, cy: float, r: float, a0: float, a1: float) -> str:
    x0, y0 = _polar(cx, cy, r, a0)
    x1, y1 = _polar(cx, cy, r, a1)
    return f"M{x0:.2f} {y0:.2f}A{r} {r} 0 {1 if a1 - a0 > 180 else 0} 1 {x1:.2f} {y1:.2f}"


def ring(score: float | None, size: int = 88, shown: float | None = None) -> str:
    """A percentage as a plain ring: the track, and an arc in the text colour. `shown` is the number
    printed in the middle when it is not the percentage (a score on its own scale)."""
    c, r = size / 2, size / 2 - 5
    out = [f'<svg class="ring" width="{size}" height="{size}" viewBox="0 0 {size} {size}" aria-hidden="true">',
           f'<circle class="track" cx="{c}" cy="{c}" r="{r}" fill="none" stroke-width="6"/>']
    if score is not None and score > 0:
        out.append(f'<path class="arc" d="{_arc(c, c, r, 0, min(359.9, 3.6 * score))}" fill="none" stroke-width="6"/>')
    label = "-" if score is None else f"{score if shown is None else shown:.0f}"
    out.append(f'<text class="num" x="{c}" y="{c + 7}" text-anchor="middle">{label}</text></svg>')
    return "".join(out)


def donut(parts: list[tuple[int, str]], size: int = 88) -> str:
    """Counts as a donut in the status colours; an empty set is the track alone."""
    c, r = size / 2, size / 2 - 5
    total = sum(n for n, _ in parts)
    out = [f'<svg class="donut" width="{size}" height="{size}" viewBox="0 0 {size} {size}" aria-hidden="true">',
           f'<circle class="track" cx="{c}" cy="{c}" r="{r}" fill="none" stroke-width="10"/>']
    at = 0.0
    for n, colour in parts:
        if not n or not total:
            continue
        span = 360 * n / total
        end = at + span - (1.5 if len([p for p in parts if p[0]]) > 1 else 0.1)
        out.append(f'<path class="s-{colour}" d="{_arc(c, c, r, at, min(end, at + 359.9))}" fill="none" stroke-width="10"/>')
        at += span
    out.append(f'<text class="num" x="{c}" y="{c + 7}" text-anchor="middle">{total}</text></svg>')
    return "".join(out)


def split_bar(parts: list[tuple[int, str]], width: int = 240, height: int = 8) -> str:
    """Counts as one bar split in the status colours."""
    total = sum(n for n, _ in parts)
    out = [f'<svg class="splitbar" viewBox="0 0 {width} {height}" preserveAspectRatio="none" aria-hidden="true">',
           f'<rect class="track-fill" width="{width}" height="{height}"/>']
    x = 0.0
    for n, colour in parts:
        if not n or not total:
            continue
        w = width * n / total
        out.append(f'<rect class="f-{colour}" x="{x:.1f}" width="{max(1.0, w - 1):.1f}" height="{height}"/>')
        x += w
    out.append("</svg>")
    return "".join(out)


# ---------------------------------------------------------------- console charts
# These carry class names and no colours: the console stylesheet colours them by the
# verdict tones (s-safe, f-weak ...), so they follow its dark and light themes.
def exposure_map(g: dict, min_width: float = 1040) -> str:
    """Issuing CAs on the left, assets in the middle, shared keys on the right when there are any.

    Assets are grouped by issuing CA and each CA sits beside the middle of its group, so links do not
    cross. Every asset row carries its certificate key. The drawing is at least `min_width` wide and
    wider when its longest labels need it, so no name is shortened; the page scrolls it sideways when
    it is wider than the window."""
    keys, cas = g["keys"], g["cas"]
    ca_rank = {c["id"]: i for i, c in enumerate(cas)}
    key_rank = {k["id"]: i for i, k in enumerate(keys)}
    assets = sorted(g["assets"], key=lambda a: (ca_rank.get(a["ca"], len(cas)), key_rank.get(a["key"], len(keys)), a["name"]))
    if not assets:
        return ""
    ch, row, head = 9.2, 34, 38
    ca_w = max([len(c["label"]) + 4 for c in cas] + [12]) * ch + 24
    name_w = max(len(a["name"]) for a in assets) * ch
    sub_w = max(len(a.get("keyname", "")) for a in assets) * ch
    key_w = (max(len(k["label"]) + 18 for k in keys) * ch + 24) if keys else 0
    box_w = max(name_w + sub_w + 60, 420)
    links = 2 if keys else 1
    span = max(150, (min_width - ca_w - box_w - key_w) / links)
    if not keys:  # nothing on the right: the room goes to the asset rows
        span, box_w = 190, max(box_w, min_width - ca_w - 190)
    width = ca_w + span + box_w + (span + key_w if keys else 0)
    h = len(assets) * row + head + 12
    x_ca, x_box, x_key = ca_w, ca_w + span, ca_w + span + box_w + span
    ay = {a["id"]: head + row * (i + 0.5) for i, a in enumerate(assets)}

    def beside(nodes: list[dict]) -> dict[str, float]:
        """Each node at the middle of the assets it joins, kept a row apart from the one above."""
        out: dict[str, float] = {}
        last = -1e9
        for n in sorted(nodes, key=lambda n: sum(ay[i] for i in n["assets"] if i in ay) / max(1, len(n["assets"]))):
            ys = [ay[i] for i in n["assets"] if i in ay]
            y = max(sum(ys) / len(ys) if ys else head + row / 2, last + row)
            out[n["id"]] = last = y
        return out

    cy, ky = beside(cas), beside(keys)
    h = max(h, max([*cy.values(), *ky.values(), 0]) + row)
    idx = {a["id"]: i for i, a in enumerate(assets)}
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width:.0f} {h:.0f}" width="{width:.0f}" '
           f'height="{h:.0f}" class="xmap" role="img" aria-label="Assets linked by issuing CA and shared certificate key">']
    out.append(f'<text x="{x_ca:.0f}" y="16" text-anchor="end" class="xmap-head">Issuing CA</text>')
    out.append(f'<text x="{x_box + 14:.0f}" y="16" class="xmap-head">Asset</text>')
    out.append(f'<text x="{x_box + box_w - 14:.0f}" y="16" text-anchor="end" class="xmap-head">Certificate key</text>')
    if keys:
        out.append(f'<text x="{x_key:.0f}" y="16" class="xmap-head">Shared key</text>')

    def curve(x0: float, y0: float, x1: float, y1: float, cls: str, i: int) -> str:
        mid = (x0 + x1) / 2
        return (f'<path d="M{x0:.0f},{y0:.1f} C{mid:.0f},{y0:.1f} {mid:.0f},{y1:.1f} {x1:.0f},{y1:.1f}" '
                f'class="{cls}" data-a="{i}" fill="none"/>')

    for a in assets:
        y = ay[a["id"]]
        if a["ca"] in cy:
            out.append(curve(x_ca + 8, cy[a["ca"]], x_box, y, "xmap-link", idx[a["id"]]))
        if a["key"] in ky:
            out.append(curve(x_box + box_w, y, x_key - 8, ky[a["key"]], "xmap-link xmap-key", idx[a["id"]]))
    for c in cas:
        y = cy[c["id"]]
        out.append(f'<circle cx="{x_ca:.0f}" cy="{y:.1f}" r="5" class="xmap-node"/>'
                   f'<text x="{x_ca - 14:.0f}" y="{y + 5:.1f}" text-anchor="end" class="xmap-label">'
                   f'{escape(c["label"])} <tspan class="xmap-n">{len(c["assets"])}</tspan>'
                   f'<title>{escape(c["id"])}</title></text>')
    for k in keys:
        y = ky[k["id"]]
        out.append(f'<circle cx="{x_key:.0f}" cy="{y:.1f}" r="5" class="xmap-node xmap-keynode"/>'
                   f'<text x="{x_key + 14:.0f}" y="{y + 5:.1f}" class="xmap-label">{escape(k["label"])} '
                   f'{escape(k["id"][:12])} <tspan class="xmap-n">{len(k["assets"])}</tspan>'
                   f'<title>public key SHA-256 {escape(k["id"])}</title></text>')
    for a in assets:
        y = ay[a["id"]]
        out.append(f'<g class="xmap-asset" data-a="{idx[a["id"]]}">'
                   f'<rect x="{x_box:.0f}" y="{y - 13:.1f}" width="{box_w:.0f}" height="26" rx="3" class="xmap-box"/>'
                   f'<rect x="{x_box:.0f}" y="{y - 13:.1f}" width="4" height="26" class="f-{escape(a["verdict"])}"/>'
                   f'<text x="{x_box + 14:.0f}" y="{y + 5:.1f}" class="xmap-label">{escape(a["name"])}</text>'
                   f'<text x="{x_box + box_w - 14:.0f}" y="{y + 5:.1f}" text-anchor="end" class="xmap-sub">'
                   f'{escape(a.get("keyname", ""))}</text></g>')
    out.append("</svg>")
    return "".join(out)


def _polar_cw(cx: float, cy: float, r: float, deg: float) -> tuple[float, float]:
    import math

    t = math.radians(deg)
    return cx + r * math.cos(t), cy + r * math.sin(t)


def _arc_cw(cx: float, cy: float, r: float, a0: float, a1: float) -> str:
    x0, y0 = _polar_cw(cx, cy, r, a0)
    x1, y1 = _polar_cw(cx, cy, r, a1)
    return f"M{x0:.1f},{y0:.1f} A{r:.1f},{r:.1f} 0 {1 if a1 - a0 > 180 else 0} 1 {x1:.1f},{y1:.1f}"


def gauge(score: float | None, cls: str, bands: list[tuple[float, str]] | None = None, size: int = 240,
          top: int = 750) -> str:
    """The readiness score on a 270 degree dial. `bands` are (lowest score, colour class) pairs from the
    scoring data; they are drawn as the thin outer scale so the score can be read against them."""
    cx = cy = size / 2
    r = size / 2 - 22
    a0, sweep = 135.0, 270.0
    label = "-" if score is None else f"{score:.0f}"
    v = None if score is None else max(0.0, min(100.0, 100.0 * float(score) / top))
    bands = [(100.0 * lo / top, colour) for lo, colour in bands or []]
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {size} {size}" width="{size}" height="{size}" '
           f'class="gauge" role="img" aria-label="Readiness {label} out of {top}">']
    edges = sorted(bands or [], key=lambda b: b[0])
    for i, (lo, colour) in enumerate(edges):
        hi = edges[i + 1][0] if i + 1 < len(edges) else 100
        g = 1.2  # degrees of gap between bands
        out.append(f'<path d="{_arc_cw(cx, cy, r + 14, a0 + sweep * lo / 100 + g, a0 + sweep * hi / 100 - g)}" '
                   f'class="gauge-band s-{escape(colour)}" fill="none" stroke-width="3"/>')
    out.append(f'<path d="{_arc_cw(cx, cy, r, a0, a0 + sweep)}" class="gauge-track" fill="none" stroke-width="14" '
               f'stroke-linecap="round"/>')
    if v:
        out.append(f'<path d="{_arc_cw(cx, cy, r, a0, a0 + sweep * v / 100)}" class="gauge-arc s-{escape(cls)}" '
                   f'fill="none" stroke-width="14" stroke-linecap="round"/>')
        x, y = _polar_cw(cx, cy, r, a0 + sweep * v / 100)
        out.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="4" class="gauge-tip"/>')
    out.append(f'<text x="{cx}" y="{cy + size * 0.07:.1f}" text-anchor="middle" class="gauge-num" '
               f'font-size="{size * (0.3 if len(label) < 4 else 0.24):.0f}">{label}</text>'
               f'<text x="{cx}" y="{cy + size * 0.2:.1f}" text-anchor="middle" class="gauge-of" font-size="15">of {top}</text>')
    for val in (0, 100):
        x, y = _polar_cw(cx, cy, r, a0 + sweep * val / 100)
        out.append(f'<text x="{x:.1f}" y="{y + 30:.1f}" text-anchor="middle" class="gauge-of" font-size="15">'
                   f'{top * val // 100}</text>')
    out.append("</svg>")
    return "".join(out)


def radar(dims: list[dict], size: int = 240, top: int = 750) -> str:
    """Subscores on one shape: each axis is one subscore from 0 at the centre to the top of the scale at the rim."""
    dims = [d for d in dims if d.get("score") is not None]
    n = len(dims)
    if n < 3:
        return ""
    pad_x, pad_y = 150, 52
    w, h = size + 2 * pad_x, size + 2 * pad_y
    cx, cy, r = w / 2, h / 2, size / 2
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" class="radar" role="img" '
           f'aria-label="Subscores: ' + escape(", ".join(f"{d['name']} {d['score']:.0f}" for d in dims)) + '">']
    ang = [-90 + 360 * i / n for i in range(n)]
    for frac in (0.25, 0.5, 0.75, 1.0):
        pts = " ".join("{:.1f},{:.1f}".format(*_polar_cw(cx, cy, r * frac, a)) for a in ang)
        out.append(f'<polygon points="{pts}" class="radar-ring" fill="none"/>')
    for a in ang:
        x, y = _polar_cw(cx, cy, r, a)
        out.append(f'<line x1="{cx}" y1="{cy}" x2="{x:.1f}" y2="{y:.1f}" class="radar-ring"/>')
    pts = " ".join("{:.1f},{:.1f}".format(*_polar_cw(cx, cy, r * max(0.0, min(1.0, d["score"] / top)), a))
                   for d, a in zip(dims, ang, strict=True))
    out.append(f'<polygon points="{pts}" class="radar-shape"/>')
    for d, a in zip(dims, ang, strict=True):
        x, y = _polar_cw(cx, cy, r * max(0.0, min(1.0, d["score"] / top)), a)
        out.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="4.5" class="f-{escape(d.get("band", "unknown"))} radar-dot"/>')
        lx, ly = _polar_cw(cx, cy, r + 16, a)
        anchor = "middle" if abs(lx - cx) < 8 else "start" if lx > cx else "end"
        dy = -22 if ly < cy - r * 0.9 else 16 if ly > cy + r * 0.9 else -3
        out.append(f'<text x="{lx:.1f}" y="{ly + dy:.1f}" text-anchor="{anchor}" class="radar-label" font-size="15">'
                   f'{escape(d["name"])}</text>'
                   f'<text x="{lx:.1f}" y="{ly + dy + 18:.1f}" text-anchor="{anchor}" class="radar-n" font-size="15">'
                   f'{d["score"]:.0f}</text>')
    out.append("</svg>")
    return "".join(out)


def area(points: list[tuple[str, float]], width: int = 720, height: int = 220, top: int = 750) -> str:
    """Score over time: one point per recorded scan, coloured by its band."""
    if len(points) < 2:
        return ""
    left, right, y0, bottom = 52, 16, 14, 34
    w, h = width - left - right, height - y0 - bottom
    n = len(points)
    xs = [left + i * w / (n - 1) for i in range(n)]
    ys = [y0 + h - max(0.0, min(1.0, v / top)) * h for _, v in points]
    line = " ".join(f"{'M' if i == 0 else 'L'}{x:.1f},{y:.1f}" for i, (x, y) in enumerate(zip(xs, ys, strict=True)))
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" class="area" role="img" '
           f'aria-label="Readiness over {n} scans, latest {points[-1][1]:.0f}">']
    for v in (0, 25, 50, 75, 100):
        y = y0 + h - v / 100 * h
        out.append(f'<line x1="{left}" y1="{y:.1f}" x2="{left + w}" y2="{y:.1f}" class="area-grid"/>'
                   f'<text x="{left - 10}" y="{y + 5:.1f}" text-anchor="end" class="area-tick" font-size="15">{top * v // 100}</text>')
    out.append(f'<path d="{line} L{xs[-1]:.1f},{y0 + h} L{xs[0]:.1f},{y0 + h} Z" class="area-fill"/>'
               f'<path d="{line}" class="area-line" fill="none"/>')
    for (label, v), x, y in zip(points, xs, ys, strict=True):
        out.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="4.5" class="f-{escape(scoring_band(v))} area-dot">'
                   f'<title>{escape(str(label)[:16].replace("T", " "))}: {v:.0f}</title></circle>')
    out.append(f'<text x="{left}" y="{height - 8}" class="area-tick" font-size="15">{escape(str(points[0][0])[:10])}</text>'
               f'<text x="{left + w}" y="{height - 8}" text-anchor="end" class="area-tick" font-size="15">'
               f'{escape(str(points[-1][0])[:10])}</text></svg>')
    return "".join(out)


def scoring_band(score: float) -> str:
    from kvant import scoring

    return scoring.band_colour(score)


def schedule(deadlines: list[dict], today: str, width: int = 980) -> str:
    """Requirement dates on one time axis, a row per standard, with today marked."""
    deadlines = [d for d in deadlines if d.get("date")]
    if not deadlines:
        return ""

    def frac(date: str) -> float:
        return int(date[:4]) + (int(date[5:7]) - 1) / 12 + (int(date[8:10]) - 1) / 365

    rows: dict[str, list[dict]] = {}
    for d in deadlines:
        rows.setdefault(d["name"], []).append(d)
    now = frac(today)
    lo = int(min([frac(d["date"]) for d in deadlines] + [now]))
    hi = int(max([frac(d["date"]) for d in deadlines] + [now])) + 1
    left = max(len(k) for k in rows) * 8.6 + 30
    top, rh = 34, 38
    h = top + rh * len(rows) + 12
    span = width - left - 24
    sx = lambda v: left + (v - lo) / (hi - lo) * span  # noqa: E731
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {h}" width="{width}" height="{h}" '
           f'class="sched" role="img" aria-label="Requirement dates by standard">']
    step = max(1, round((hi - lo) / 10))
    for yr in range(lo, hi + 1, step):
        x = sx(yr)
        out.append(f'<line x1="{x:.1f}" y1="{top - 8}" x2="{x:.1f}" y2="{h - 6}" class="sched-grid"/>'
                   f'<text x="{x:.1f}" y="16" text-anchor="middle" class="sched-tick" font-size="15">{yr}</text>')
    out.append(f'<rect x="{left:.1f}" y="{top - 8}" width="{max(0.0, sx(now) - left):.1f}" height="{h - top + 2}" class="sched-past"/>')
    for i, (name, ds) in enumerate(sorted(rows.items(), key=lambda kv: min(d["date"] for d in kv[1]))):
        y = top + rh * i + rh / 2
        out.append(f'<line x1="{left:.1f}" y1="{y:.1f}" x2="{left + span:.1f}" y2="{y:.1f}" class="sched-row"/>'
                   f'<text x="{left - 16:.1f}" y="{y + 5:.1f}" text-anchor="end" class="sched-label" font-size="15">'
                   f'{escape(name)}</text>')
        for d in ds:
            cls = "f-weak" if d["status"] == "passed" else "f-vulnerable"
            out.append(f'<circle cx="{sx(frac(d["date"])):.1f}" cy="{y:.1f}" r="{min(6 + d["asset_count"] * 0.6, 12):.1f}" '
                       f'class="{cls} sched-dot"><title>{escape(d["date"])}: {escape(d["text"])} '
                       f'({d["asset_count"]} assets, {d["findings"]} findings)</title></circle>')
    x = sx(now)
    out.append(f'<line x1="{x:.1f}" y1="{top - 14}" x2="{x:.1f}" y2="{h - 4}" class="sched-now"/>'
               f'<text x="{x + 8:.1f}" y="{h - 8}" class="sched-nowlabel" font-size="15">today</text></svg>')
    return "".join(out)


def badge(score: float | None, band: str = "") -> str:
    """A readiness badge that stands alone: two tones from the theme file, no stylesheet."""
    tok = S.theme()["tokens"]["dark"]
    left = S.t("sections.readiness").lower()
    right = S.t("readiness.none") if score is None else f"{score:.0f}"
    if score is not None:
        from kvant import scoring

        right += f" / {scoring.top()}"
    lw, rw = len(left) * 6.6 + 16, len(right) * 7.2 + 18
    w = lw + rw
    title = f"{left}: {right}"
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{w:.0f}" height="22" viewBox="0 0 {w:.0f} 22" role="img" '
            f'aria-label="{escape(title)}"><title>{escape(title)}</title>'
            f'<rect width="{w:.0f}" height="22" rx="3" fill="{tok["bg"]}"/>'
            f'<rect x="{lw:.0f}" width="{rw:.0f}" height="22" rx="3" fill="{tok["text"]}"/>'
            f'<rect x="{lw:.0f}" width="4" height="22" fill="{tok["text"]}"/>'
            f'<g font-family="DejaVu Sans Mono,Menlo,Consolas,monospace" font-size="11">'
            f'<text x="8" y="15" fill="{tok["text"]}">{escape(left)}</text>'
            f'<text x="{lw + rw / 2:.0f}" y="15" fill="{tok["bg"]}" font-weight="700" text-anchor="middle">{escape(right)}</text>'
            f'</g></svg>')
