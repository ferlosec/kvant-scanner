"""The HTML report: one self-contained file that reads well printed.

Sections: summary, deadlines, technical detail with evidence, assumptions,
data sources. Organisation name and logo are optional; the logo must be PNG or JPEG.
"""

from __future__ import annotations

import base64
from pathlib import Path
from typing import Any

from jinja2 import Environment, PackageLoader, select_autoescape
from markupsafe import Markup, escape

from kvant import __version__, datastore
from kvant import strings as S
from kvant.model import ScanResult
from kvant.output import charts

LEVELS = ("summary", "full")


def logo_data(path: str | None) -> tuple[bytes, str] | None:
    if not path:
        return None
    raw = Path(path).read_bytes()[:2_000_000]
    if raw[:8] == b"\x89PNG\r\n\x1a\n":
        return raw, "image/png"
    if raw[:3] == b"\xff\xd8\xff":
        return raw, "image/jpeg"
    raise ValueError(S.t("report.bad_logo"))


def model(r: ScanResult, org_name: str = "", logo: str | None = None, level: str = "full") -> dict[str, Any]:
    """What the report draws: the same model the terminal and the web console read (kvant.present)."""
    from importlib import resources

    from kvant import present

    m = present.scan(r, info=level == "full")
    srcs = datastore.sources()
    used = sorted({s for f in r.findings for s in f.classification.sources})
    lg = logo_data(logo)
    css = (resources.files("kvant") / "templates" / "report.css").read_text(encoding="utf-8")
    return {
        "r": r, "m": m, "org_name": org_name, "level": level, "version": __version__, "t": S.t,
        "logo": (f"data:{lg[1]};base64," + base64.b64encode(lg[0]).decode()) if lg else "",
        "mark": charts.mark(20), "ring": charts.ring(m["readiness"]["pct"], 64, m["readiness"]["score"]),
        "donut": charts.donut([(x["n"], x["colour"]) for x in m["kx"]], 64),
        "sevbar": charts.split_bar([(x["n"], x["colour"]) for x in m["severity"]]),
        "css": charts.theme_css() + "\n:root{" + charts.theme_vars("light") + "}\n" + css,
        "sources": [{"id": s, **srcs[s]} for s in used if s in srcs],
        "data_version": r.data_version, "generated": str(r.finished or r.started)[:10],
    }


def _wbr(s: object) -> Markup:
    """A host name may break after a dot or before its port, never inside a label."""
    return Markup(str(escape(s)).replace(".", ".<wbr>").replace(":", "<wbr>:"))  # noqa: S704  # nosec B704 - escaped first


def add_filters(e: Environment) -> Environment:
    """The filters the shared parts use, the same in the console and the report."""
    e.filters["num"] = lambda v: f"{v:.0f}" if isinstance(v, (int, float)) else "-"
    e.filters["when"] = lambda v: str(v)[:16].replace("T", " ")
    e.filters["wbr"] = _wbr
    return e


def _env() -> Environment:
    return add_filters(Environment(loader=PackageLoader("kvant", "templates"),
                                   autoescape=select_autoescape(["html", "j2"]), trim_blocks=True, lstrip_blocks=True))


def html(r: ScanResult, **kw) -> str:
    return _env().get_template("report.html.j2").render(**model(r, **kw))


def job_summary(r: ScanResult, outcome: str, fails: list[str], open_q: list[str], diff: dict | None = None) -> str:
    """Markdown for a CI job summary: the result, the summary, the services and the findings."""
    from kvant import present

    t = S.t

    def cell(s: object) -> str:
        return str(s).replace("|", "\\|").replace("\n", " ")

    m = present.scan(r)
    out = [f"## {t('brand')}", "", f"**{t('gate.' + outcome)}** · {t('sections.readiness')} **{m['readiness']['text']}**", ""]
    if m["summary"]:
        out += [cell(" ".join(m["summary"])), ""]
    for label, items in ((t("gate.fail"), fails), (t("gate.inconclusive"), open_q)):
        if items:
            out += [f"**{label}**", ""] + [f"- {cell(x)}" for x in items] + [""]
    if m["services"]:
        cols = ("verdict", "score", "service", "negotiated", "preferred", "fallback", "auth")
        out += ["| " + " | ".join(t(f"columns.{k}") for k in cols) + " |", "|" + " --- |" * len(cols)]
        for s in m["services"]:
            score = "-" if s["score"] is None else f"{s['score']:.0f}"
            out.append(f"| {s['verdict']['label']} | {score} | `{cell(s['name'])}` | {cell(s['negotiated'])} | "
                       f"{cell(s['preferred'])} | {s['fallback']} | {s['auth']['label']} |")
        out.append("")
    if diff is not None:
        out += [f"| {t('diff.title')} | {t('sections.findings')} |", "| --- | ---: |"]
        out += [f"| {t('diff.' + k)} | {len(diff.get(k) or [])} |" for k in ("regressed", "new", "improved", "removed")]
        out += [""]
    if m["findings"]:
        out += [f"| {t('columns.severity')} | {t('columns.id')} | {t('columns.title')} | {t('columns.seen')} |",
                "| --- | --- | --- | --- |"]
        out += [f"| {x['severity']['label']} | {x['id']} | {cell(x['title'])} | {cell(x['seen'])} |"
                for x in m["findings"][:50]]
        out.append("")
    return "\n".join(out) + "\n"
