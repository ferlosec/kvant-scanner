"""Web console: `kvant web`.

Server-rendered pages. One small script from this server adds the theme switch,
instant table filtering and highlighting on the exposure map; every page works
without it. Listens on 127.0.0.1 by default; on
any other address an access token is required (KVANT_WEB_TOKEN or a random
token printed at start). Strict Content-Security-Policy, CSRF tokens on every
form, escaped output.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import os
import secrets
import sqlite3
from typing import Any
from urllib.parse import urlencode

from jinja2 import Environment, PackageLoader, select_autoescape
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles

from kvant import __version__, history, view
from kvant import strings as S
from kvant.model import COUNTED, VERDICT_LABEL, VERDICT_ORDER, ScanResult
from kvant.output import charts

CSP = ("default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self' data:; connect-src 'self'; "
       "form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
LOCAL_HOSTS = ("127.0.0.1", "localhost", "[::1]", "::1")
SECRET = secrets.token_bytes(32)


class State:
    token: str | None = None
    result_file: str | None = None
    loopback: bool = True

    @classmethod
    def can_scan(cls) -> bool:
        """Scans start from the console only when it serves this machine alone and shows the history."""
        return cls.loopback and not cls.token and not cls.result_file


def _wordmark() -> list[tuple[str, str]]:
    """The terminal wordmark, row by row, split where the K ends: the console shows the same logo."""
    from kvant.output.terminal import K_END, WORDMARK

    return [(row[:k], row[k:].rstrip()) for row, k in zip(WORDMARK, K_END, strict=True)]


def _band_class(score) -> str:
    from kvant import scoring

    return scoring.band_colour(score)


def _top() -> int:
    from kvant import scoring

    return scoring.top()


def _pct(score) -> int:
    """A score as a whole percentage of the scale, for bar widths."""
    return max(0, min(100, round(100 * score / _top()))) if isinstance(score, (int, float)) else 0


def _scored(rows) -> list[dict[str, Any]]:
    """Subscore or standard rows with the band each is drawn in."""
    return [{**d, "id": k, "band": _band_class(d["score"])} for k, d in (rows or {}).items()]


def _env() -> Environment:
    e = Environment(loader=PackageLoader("kvant", "templates/web"), autoescape=select_autoescape(["html", "j2"]),
                    trim_blocks=True, lstrip_blocks=True)
    e.globals.update(wordmark=_wordmark(), verdict_label=VERDICT_LABEL, verdict_order=VERDICT_ORDER, version=__version__, chip=view.CHIP,
                     band_class=_band_class, top=_top, sev_label=lambda s: S.label("severity", s))
    e.filters["pct"] = _pct
    e.filters["num"] = lambda v: f"{v:.0f}" if isinstance(v, (int, float)) else "-"
    e.filters["when"] = lambda s: str(s)[:16].replace("T", " ")
    return e


ENV = _env()


def _sign(v: str) -> str:
    return v + "." + hmac.new(SECRET, v.encode(), hashlib.sha256).hexdigest()


def _unsign(s: str | None) -> str | None:
    if not s or "." not in s:
        return None
    v, sig = s.rsplit(".", 1)
    return v if hmac.compare_digest(sig, hmac.new(SECRET, v.encode(), hashlib.sha256).hexdigest()) else None


class Security(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        if State.loopback:
            # A page on another site can point its own name at 127.0.0.1. Requests that do not name this
            # machine in Host are refused, so such a page cannot read the console or start a scan.
            host = request.headers.get("host", "")
            name = host.rsplit(":", 1)[0] if not host.endswith("]") else host
            if name not in LOCAL_HOSTS and host != "testserver":
                return PlainTextResponse("this console answers on 127.0.0.1 only", status_code=403)
        if State.token and request.url.path not in ("/login", "/__kvant__") and not request.url.path.startswith("/static/"):
            if _unsign(request.cookies.get("kvant_session")) != "ok":
                return RedirectResponse("/login", status_code=303)
        if request.method == "POST":
            origin = request.headers.get("origin")
            if origin and origin.rstrip("/") != f"{request.url.scheme}://{request.url.netloc}":
                return PlainTextResponse("cross-origin request refused", status_code=403)
        resp: Response = await call_next(request)
        resp.headers["Content-Security-Policy"] = CSP
        resp.headers["X-Content-Type-Options"] = "nosniff"
        # same-origin, not no-referrer: with no-referrer a browser sends "Origin: null" on the console's
        # own forms, which the check above has to refuse. Nothing is sent to any other site either way.
        resp.headers["Referrer-Policy"] = "same-origin"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Cache-Control"] = "no-store"
        return resp


def _csrf(request: Request) -> tuple[str, str | None]:
    """(token for forms, cookie value to set if new)."""
    cur = _unsign(request.cookies.get("kvant_csrf"))
    if cur:
        return cur, None
    t = secrets.token_urlsafe(24)
    return t, _sign(t)


def render(request: Request, name: str, **ctx) -> HTMLResponse:
    token, new_cookie = _csrf(request)
    ctx.setdefault("result_file", os.path.basename(State.result_file) if State.result_file else "")
    from kvant.web import jobs

    job = jobs.running()
    ctx.setdefault("can_scan", State.can_scan())
    ctx.setdefault("running_job", job.id if job else "")
    r = ctx.get("r")
    if r is not None:
        ctx.setdefault("target_line", view.targets_line(r))
        ctx.setdefault("nav_counts", {"assets": sum(1 for a in r.assets if a.score.get("score") is not None),
                                      "risks": len({f.rule_id for f in r.findings
                                                    if view.severity(f) not in ("pass", "info")}),
                                      "code": sum(1 for f in r.findings if f.status == COUNTED and f.evidence
                                                  and f.evidence[0].kind in ("file", "config", "binary", "dependency"))})
    html = ENV.get_template(name).render(request=request, csrf=token, nav=name.split(".")[0], **ctx)
    resp = HTMLResponse(html)
    if new_cookie:
        resp.set_cookie("kvant_csrf", new_cookie, httponly=True, samesite="strict",
                        secure=request.url.scheme == "https")
    return resp


async def _check_csrf(request: Request) -> dict[str, Any]:
    form = await request.form()
    sent = str(form.get("csrf", ""))
    have = _unsign(request.cookies.get("kvant_csrf"))
    if not have or not hmac.compare_digest(sent, have):
        raise PermissionError("CSRF token missing or wrong")
    return dict(form)


# ---------------------------------------------------------------- data
def _load(request: Request) -> tuple[ScanResult | None, int | None, list[dict]]:
    scans = []
    try:
        scans = history.listing(limit=100)
    except sqlite3.Error:
        pass
    if State.result_file:
        with open(State.result_file, encoding="utf-8") as fh:
            return ScanResult.from_json(fh.read()), None, scans
    sid = request.query_params.get("scan")
    try:
        sid_i = int(sid) if sid else (scans[0]["id"] if scans else None)
    except ValueError:
        sid_i = None
    if sid_i is None:
        return None, None, scans
    try:
        return history.get(sid_i), sid_i, scans
    except KeyError:
        return None, None, scans


# ---------------------------------------------------------------- pages
def _ctx(request: Request):
    """The scan every page works on, or the empty page when there is none."""
    r, sid, scans = _load(request)
    if r is None:
        return None, render(request, "empty.html.j2", scans=scans, sid=None)
    by_asset: dict[str, list] = {}
    for f in r.findings:
        by_asset.setdefault(f.asset_id, []).append(f)
    return {"r": r, "sid": sid, "scans": scans, "by_asset": by_asset}, None


def _row(a, fs) -> dict[str, Any]:
    neg, fb = view.key_exchange(a, fs)
    key, sig = view.certificate(a, fs)
    b = view.backends(a)
    st = view.status(a)
    return {"a": a, "kx": neg, "fallback": fb, "key": key, "sig": sig, "backends": b, "status": st["id"],
            "status_label": st["label"], "status_tone": st["tone"], "status_text": st["text"],
            "address": a.tags.get("address", ""), "service": a.tags.get("service", ""),
            "score": a.score.get("score"), "band": _band_class(a.score.get("score")),
            "hndl": (a.risk.get("hndl") or {}).get("level", "none"), "network": a.type in view.NETWORK}


def _bands() -> list[tuple[float, str]]:
    from kvant import datastore

    return sorted((b["min"], b["colour"]) for b in datastore.load("scoring.yaml")["bands"].values())


async def overview(request: Request):
    ctx, empty = _ctx(request)
    if empty:
        return empty
    r = ctx["r"]
    o = r.summary.get("overall", {})
    dims = _scored(o.get("dimensions"))
    trend = history.trend(None, 500, r.targets, ctx["sid"]) if not State.result_file else []
    checked, skipped = view.split_checked(r)
    rows = [_row(a, ctx["by_asset"].get(a.id, [])) for a in checked]
    worst = sorted([x for x in rows if x["score"] is not None],
                   key=lambda x: (VERDICT_ORDER.index(x["a"].verdict), x["score"]))[:8]
    domains = [{"name": k, **g, "cls": _band_class(g.get("score"))} for k, g in (r.summary.get("domains") or {}).items()]
    dl = view.deadline_rows(r)
    nxt = next((d for d in dl if d["status"] == "upcoming"), None)
    passed = sum(1 for d in r.deadlines if d["status"] == "passed")
    prev = trend[-2][1] if len(trend) > 1 else None
    return render(request, "overview.html.j2", **ctx, o=o, band=_band_class(o.get("score")), dims=dims,
                  gauge=charts.gauge(o.get("score"), _band_class(o.get("score")), _bands(), size=200, top=_top()),
                  trend_chart=charts.area(trend, top=_top()), trend_n=len(trend),
                  delta=None if prev is None or o.get("score") is None else round(o["score"] - prev),
                  standards=_scored(o.get("standards")), unmet=[x for x in o.get("requirements", []) if x["met"] < 1][:6],
                  radar=charts.radar(dims, size=200, top=_top()),
                  hndl=r.summary.get("hndl") or {"level": "none", "counts": {}},
                  asset_verdicts=r.summary.get("asset_verdicts") or {}, deadlines=dl, next_deadline=nxt,
                  passed_deadlines=passed, posture=view.posture(checked), inventory=view.inventory(r), worst=worst,
                  domains=domains, skipped=skipped, elapsed=view.elapsed(r), handshakes=view.handshakes(r),
                  info=sum(1 for f in r.findings if f.status != COUNTED), checks=view.checks(r),
                  counted=sum(1 for f in r.findings if f.status == COUNTED))


SORT_KEYS = {
    "verdict": lambda x: VERDICT_ORDER.index(x["a"].verdict),
    "score": lambda x: (x["score"] is None, x["score"] or 0),
    "name": lambda x: x["a"].name, "type": lambda x: x["a"].type,
    "kx": lambda x: x["kx"], "cert": lambda x: x["key"],
    "backends": lambda x: (x["backends"] or (0, 0))[0] / max(1, (x["backends"] or (0, 1))[1]),
    "hndl": lambda x: {"critical": 0, "high": 1, "medium": 2, "low": 3}.get(x["hndl"], 4),
}


async def assets(request: Request):
    ctx, empty = _ctx(request)
    if empty:
        return empty
    r, q = ctx["r"], request.query_params
    checked, skipped = view.split_checked(r)
    rows = [_row(a, ctx["by_asset"].get(a.id, [])) for a in checked]
    f_verdict, f_type, f_text = q.get("verdict", ""), q.get("type", ""), q.get("q", "")
    if f_verdict:
        rows = [x for x in rows if x["a"].verdict == f_verdict]
    if f_type:
        rows = [x for x in rows if x["a"].type == f_type]
    if f_text:
        rows = [x for x in rows if f_text.lower() in x["a"].name.lower()]
    sort = q.get("sort", "verdict")
    rows.sort(key=lambda x: (SORT_KEYS.get(sort, SORT_KEYS["verdict"])(x), x["a"].name), reverse=q.get("dir") == "desc")
    base = {k: v for k, v in q.items() if k not in ("sort", "dir")}

    def sort_link(k):
        d = "desc" if sort == k and q.get("dir") != "desc" else "asc"
        return "?" + urlencode({**base, "sort": k, "dir": d})

    all_rows = [a for a in checked]
    vcounts = {v: sum(1 for a in all_rows if a.verdict == v) for v in VERDICT_ORDER}

    def vlink(v):
        return "?" + urlencode({**{k: x for k, x in q.items() if k != "verdict"}, **({"verdict": v} if v else {})})

    return render(request, "assets.html.j2", **ctx, rows=rows, sort_link=sort_link, sort=sort, skipped=skipped,
                  vcounts=vcounts, vlink=vlink, total=len(all_rows), sort_dir=q.get("dir", "asc"),
                  types=sorted({a.type for a in checked}), f=dict(verdict=f_verdict, type=f_type, q=f_text))


async def asset(request: Request):
    ctx, empty = _ctx(request)
    if empty:
        return empty
    r = ctx["r"]
    aid = request.query_params.get("id", "")
    a = r.asset(aid)
    if a is None:
        return PlainTextResponse("asset not found", status_code=404)
    fs = sorted(r.findings_for(aid), key=lambda f: (f.status != COUNTED, VERDICT_ORDER.index(f.verdict)))
    tls, ssh = a.details.get("tls") or {}, a.details.get("ssh") or {}
    dims = _scored(a.score.get("dimensions"))
    return render(request, "asset.html.j2", **ctx, a=a, findings=fs, row=_row(a, fs), tls=tls, ssh=ssh, dims=dims,
                  chain=view.chain(fs), coverage=a.details.get("coverage") or {},
                  standards=_scored(a.score.get("standards")), requirements=a.score.get("requirements") or [],
                  ring=charts.gauge(a.score.get("score"), _band_class(a.score.get("score")), _bands(), size=190,
                                    top=_top()),
                  radar=charts.radar(dims, size=220, top=_top()), offer=_offer(tls))


async def exposure_map(request: Request):
    ctx, empty = _ctx(request)
    if empty:
        return empty
    r = ctx["r"]
    g = view.exposure_graph(r)
    return render(request, "map.html.j2", **ctx, graph=g, svg=charts.exposure_map(g))


async def code(request: Request):
    ctx, empty = _ctx(request)
    if empty:
        return empty
    r, q = ctx["r"], request.query_params
    names = {a.id: a.name for a in r.assets}
    rows = []
    for f in r.findings:
        e = f.evidence[0] if f.evidence else None
        if e is None or e.kind not in ("file", "config", "binary", "dependency"):
            continue
        rows.append({"f": f, "where": e.location, "excerpt": e.excerpt, "language": e.data.get("language", e.kind),
                     "trace": e.data.get("trace") or [],
                     "asset": names.get(f.asset_id, ""), "counted": f.status == COUNTED})
    f_verdict, f_text, show = q.get("verdict", ""), q.get("q", ""), q.get("show", "counted")
    total = len(rows)
    if show != "all":
        rows = [x for x in rows if x["counted"]]
    if f_verdict:
        rows = [x for x in rows if x["f"].verdict == f_verdict]
    if f_text:
        rows = [x for x in rows if f_text.lower() in (x["where"] + " " + x["f"].title).lower()]
    rows.sort(key=lambda x: (not x["counted"], VERDICT_ORDER.index(x["f"].verdict), x["where"]))
    return render(request, "code.html.j2", **ctx, rows=rows[:2000], shown=len(rows), total=total,
                  f=dict(verdict=f_verdict, q=f_text, show=show))


async def history_page(request: Request):
    r, sid, scans = _load(request)
    trend = history.trend(None, 500, r.targets if r else None) if not State.result_file else []
    q = request.query_params
    d = None
    a_id, b_id = q.get("a", ""), q.get("b", "")
    error = ""
    if a_id.isdigit() and b_id.isdigit():
        try:
            d = history.diff(history.get(int(a_id)), history.get(int(b_id)))
        except KeyError:
            error = "One of those scans is no longer in the history."
    return render(request, "history.html.j2", r=r, sid=sid, scans=scans, trend_chart=charts.area(trend, width=1100, height=260, top=_top()),
                  diff=d, a_id=a_id, b_id=b_id, error=error, from_file=bool(State.result_file))


async def deadlines(request: Request):
    ctx, empty = _ctx(request)
    if empty:
        return empty
    r = ctx["r"]
    o = r.summary.get("overall", {})
    return render(request, "deadlines.html.j2", **ctx, rows=sorted(r.deadlines, key=lambda d: (d["date"] or "9999", d["name"])),
                  standards=_scored(o.get("standards")), requirements=o.get("requirements") or [],
                  timeline=charts.schedule(r.deadlines, str(r.started)[:10], width=1040),
                  passed=sum(1 for d in r.deadlines if d["status"] == "passed"),
                  upcoming=sum(1 for d in r.deadlines if d["status"] == "upcoming"))


async def risks(request: Request):
    from kvant import datastore

    ctx, empty = _ctx(request)
    if empty:
        return empty
    r = ctx["r"]
    o = r.summary.get("overall", {})
    c = view.checks(r)
    sc = datastore.load("scoring.yaml")
    band = _band_class(o.get("score"))
    from kvant import scoring

    label = scoring.band(o.get("score")) if o.get("score") is not None else ""
    show = request.query_params.get("show", "all")
    nxt = next((d for d in view.deadline_rows(r) if d["status"] == "upcoming"), None)
    return render(request, "risks.html.j2", **ctx, c=c, o=o, band=band, band_label=label, next_deadline=nxt,
                  standards=_scored(o.get("standards")),
                  grade_help=(sc["grades"].get(c["grade"]) or {}).get("help", ""),
                  show=show if show in ("all", "failed", "passed", "notes") else "all")


async def explain(request: Request):
    from kvant import catalogue

    r, sid, scans = _load(request)
    rid = request.query_params.get("id", "").upper()
    e = catalogue.get(rid)
    if e is None:
        return PlainTextResponse("no finding with that ID", status_code=404)
    return render(request, "explain.html.j2", r=r, sid=sid, scans=scans, rid=rid, e=e, touches=catalogue.touches(rid))


def _offer(tls: dict[str, Any]) -> dict[str, Any]:
    """What the browser-class probe sent, for the handshake path drawing."""
    for p in tls.get("probes") or []:
        if p.get("id") == "modern":
            return p.get("offer") or {}
    return {}


async def scan_new(request: Request):
    from kvant.web import jobs

    r, sid, scans = _load(request)
    error, typed, mode = "", "", "check"
    if request.method == "POST":
        if not State.can_scan():
            return PlainTextResponse("scans cannot be started from this console", status_code=403)
        try:
            form = await _check_csrf(request)
        except PermissionError as e:
            return PlainTextResponse(str(e), status_code=403)
        typed, mode = str(form.get("targets", "")), str(form.get("mode", "check"))
        try:
            job = jobs.start(jobs.parse_targets(typed), "map" if mode == "map" else "check", bool(form.get("full")))
            return RedirectResponse(f"/scan/run?id={job.id}", status_code=303)
        except ValueError as e:
            error = str(e)
    return render(request, "scan.html.j2", r=r, sid=sid, scans=scans, error=error, typed=typed, mode=mode,
                  recent=[s for s in scans[:6]])


async def scan_run(request: Request):
    from kvant.web import jobs

    r, sid, scans = _load(request)
    job = jobs.get(request.query_params.get("id", ""))
    if job is None:
        return RedirectResponse("/scan", status_code=303)
    return render(request, "run.html.j2", r=r, sid=sid, scans=scans, job=job.snapshot())


async def api_job(request: Request):
    from kvant.web import jobs

    job = jobs.get(request.query_params.get("id", ""))
    if job is None:
        return JSONResponse({"error": "no such scan"}, status_code=404)
    return JSONResponse(job.snapshot())


async def api_index(request: Request):
    """What the search box finds: pages, assets and finding IDs of the scan on screen."""
    r, sid, _scans = _load(request)
    qs = f"scan={sid}" if sid else ""
    items = [{"kind": "page", "label": label, "href": path + (("?" + qs) if qs else "")}
             for label, path in (("Overview", "/"), ("Risks", "/risks"), ("Assets", "/assets"), ("Exposure map", "/map"),
                                 ("Code findings", "/code"),
                                 ("Deadlines", "/deadlines"), ("History and comparison", "/history"))]
    if State.can_scan():
        items.append({"kind": "page", "label": "New scan", "href": "/scan"})
    if r is not None:
        for a in r.assets:
            if a.score.get("score") is None:
                continue
            items.append({"kind": "asset", "label": a.name, "note": view.CHIP[a.verdict], "tone": a.verdict,
                          "href": "/asset?" + urlencode({"id": a.id, **({"scan": sid} if sid else {})})})
        seen = set()
        for f in r.findings:
            if f.rule_id and f.rule_id not in seen:
                seen.add(f.rule_id)
                items.append({"kind": "finding", "label": f.rule_id, "note": f.title,
                              "href": "/explain?" + urlencode({"id": f.rule_id, **({"scan": sid} if sid else {})})})
    return JSONResponse({"items": items})


EXPORTS = {
    "json": ("kvant-result.json", "application/json"),
    "cbom": ("kvant-cbom.cdx.json", "application/json"),
    "sarif": ("kvant.sarif", "application/json"),
    "csv": ("kvant-findings.csv", "text/csv"),
    "html": ("kvant-report.html", "text/html"),
    "badge": ("kvant-badge.svg", "image/svg+xml"),
}


async def export(request: Request):
    """The scan on screen in one of the file formats, as a download."""
    import json

    r, _sid, _scans = _load(request)
    fmt = request.query_params.get("format", "")
    if r is None or fmt not in EXPORTS:
        return PlainTextResponse("no such export", status_code=404)
    from kvant.output import cbom, report, sarif, tabular

    o = r.summary.get("overall", {})
    body = {"json": lambda: r.to_json(), "cbom": lambda: json.dumps(cbom.build(r), indent=2),
            "sarif": lambda: json.dumps(sarif.build(r), indent=2), "csv": lambda: tabular.findings_csv(r),
            "html": lambda: report.html(r), "badge": lambda: charts.badge(o.get("score"), o.get("band", ""))}[fmt]()
    name, mime = EXPORTS[fmt]
    return Response(body, media_type=mime, headers={"Content-Disposition": f'attachment; filename="{name}"'})


async def login(request: Request):
    if request.method == "POST":
        try:
            form = await _check_csrf(request)
        except PermissionError as e:
            return PlainTextResponse(str(e), status_code=403)
        if State.token and hmac.compare_digest(str(form.get("token", "")), State.token):
            resp = RedirectResponse("/", status_code=303)
            resp.set_cookie("kvant_session", _sign("ok"), httponly=True, samesite="strict",
                            secure=request.url.scheme == "https")
            return resp
        return render(request, "login.html.j2", error="Wrong token.")
    return render(request, "login.html.j2", error="")


def _moved(to: str):
    async def go(request: Request):
        return RedirectResponse(to + (f"?{request.url.query}" if request.url.query else ""), status_code=303)

    return go


def build_app() -> Starlette:
    from importlib import resources

    static = str(resources.files("kvant") / "templates" / "web" / "static")
    return Starlette(routes=[
        Route("/", overview), Route("/assets", assets), Route("/asset", asset), Route("/deadlines", deadlines),
        Route("/map", exposure_map), Route("/code", code), Route("/history", history_page), Route("/explain", explain),
        Route("/risks", risks), Route("/services", _moved("/assets")), Route("/service", _moved("/asset")),
        Route("/findings", _moved("/risks")),
        Route("/scan", scan_new, methods=["GET", "POST"]), Route("/scan/run", scan_run),
        Route("/api/job", api_job), Route("/api/index", api_index), Route("/export", export),
        Route("/login", login, methods=["GET", "POST"]), Route(IDENTITY_PATH, identity),
        Mount("/static", app=StaticFiles(directory=static), name="static"),
    ], middleware=[Middleware(Security)])


IDENTITY_PATH = "/__kvant__"
PORTS = range(8787, 8807)


async def identity(request: Request) -> Response:
    """Lets a second kvant find a console that is already running on this machine."""
    return JSONResponse({"app": "kvant", "version": __version__})


def _probe(port: int, host: str = "127.0.0.1") -> str:
    """'kvant' when an earlier kvant console answers on the port, 'busy' when something else holds it, '' when free."""
    import http.client
    import socket

    try:
        with socket.create_connection((host, port), timeout=0.3):
            pass
    except OSError:
        return ""
    try:
        conn = http.client.HTTPConnection(host, port, timeout=1.0)
        conn.request("GET", IDENTITY_PATH)
        body = conn.getresponse().read(200)
        conn.close()
        return "kvant" if b'"app": "kvant"' in body or b'"app":"kvant"' in body else "busy"
    except (OSError, http.client.HTTPException):
        return "busy"


def existing_console(host: str = "127.0.0.1", ports=PORTS) -> str | None:
    for port in ports:
        if _probe(port, host) == "kvant":
            return f"http://{host}:{port}/"
    return None


def free_port(host: str = "127.0.0.1", start: int = PORTS.start) -> int:
    import socket

    for port in range(start, start + 200):
        with socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_STREAM) as sk:
            try:
                sk.bind((host, port))
            except OSError:
                continue
            return port
    raise OSError("no free port")


def wait_ready(port: int, host: str = "127.0.0.1", timeout: float = 10.0) -> bool:
    import time

    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if _probe(port, host) == "kvant":
            return True
        time.sleep(0.1)
    return False


def serve(host: str, port: int, result_file: str | None = None, quiet: bool = False) -> int:
    import uvicorn

    State.result_file = result_file
    loopback = host == "localhost"
    try:
        loopback = loopback or ipaddress.ip_address(host).is_loopback
    except ValueError:
        pass
    State.loopback = loopback
    if not loopback:
        State.token = os.environ.get("KVANT_WEB_TOKEN") or secrets.token_urlsafe(24)
        if not os.environ.get("KVANT_WEB_TOKEN"):
            print(f"Access token: {State.token}")
        print("Exposed beyond this machine: serve it behind TLS (a reverse proxy) so the token is not sent in "
              "clear.")
    if not quiet:
        print(f"KVANT web console on http://{host}:{port}/")
    uvicorn.run(build_app(), host=host, port=port, log_level="warning", server_header=False)
    return 0
