"""kvant command line."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

from kvant import __version__, clock

COMMANDS = ("scan", "map", "code", "update", "web", "diff", "ci", "report", "history", "watch", "lab", "init-scope", "data",
            "decrypt", "explain", "mcp")
FORMATS = ("json", "jsonl", "cbom", "cbom-xml", "sarif", "csv", "html", "badge")
REPORT_FORMATS = {"summary": ("json", "cbom", "html"),
                  "full": FORMATS}


def _scan_args(p: argparse.ArgumentParser) -> None:
    g = p.add_argument_group("What to scan")
    g.add_argument("targets", nargs="*", help="domains, host[:port], URLs, CIDRs, paths, git URLs, image:REF, "
                                              "docker-archive:FILE, oci:DIR, aws:[profile], @listfile")
    g.add_argument("--scope", help="scope file (allowed domains, CIDRs, paths, repos, images, limits)")
    g.add_argument("--ports", default="", help="comma-separated ports to probe instead of the defaults")
    g.add_argument("--all-ports", action="store_true", help="probe every service port in data/ports.yaml")
    g.add_argument("--resolve", action="append", default=[], metavar="NAME=IP[,IP]",
                   help="use these addresses for NAME instead of DNS (repeatable)")
    g.add_argument("-T", "--targets-file", action="append", default=[], metavar="FILE",
                   help="read targets from FILE, one per line; lines starting with # are skipped (repeatable)")
    g.add_argument("--third-party", action="store_true",
                   help="handshake with provider hosts found through CNAME and MX records")
    g.add_argument("--discover", action="store_true", default=None,
                   help="certificate transparency and DNS SRV discovery for in-scope names")
    g = p.add_argument_group("Probing")
    g.add_argument("--full", action="store_true",
                   help="full enumeration: every group, TLS 1.0 and SSL 3.0 alone, every cipher suite, observed clients")
    g.add_argument("--enumerate", action="store_true", default=None, help=argparse.SUPPRESS)
    g.add_argument("--ca-file", default="", help="PEM file of private CA certificates for chain validation")
    g.add_argument("--insecure", action="store_true",
                   help="chains that fail validation are recorded as informational (still audited)")
    g.add_argument("--standards", "--compliance", default="", metavar="IDS",
                   help="compliance mode: only these standard ids, comma-separated (see kvant data standards)")
    g = p.add_argument_group("Limits")
    g.add_argument("-j", "--concurrency", type=int, default=0, metavar="N",
                   help="connections open at once across all targets (default from the scope limits)")
    g.add_argument("--per-target", type=int, default=0, metavar="N",
                   help="connections open at once to one address and port (default from the scope limits)")
    g.add_argument("--rate", type=float, default=0.0, metavar="N",
                   help="new connections per second to one address (default from the scope limits)")
    g.add_argument("--max-files", type=int, default=200_000, metavar="N", help="most files read from a path (default 200000)")


    g = p.add_argument_group("Output")
    g.add_argument("--report", choices=tuple(REPORT_FORMATS), help="write reports and exports to --out")
    g.add_argument("-f", "--format", default="", help=f"comma-separated outputs: {', '.join(FORMATS)}")
    g.add_argument("-o", "--out", default="kvant-out", help="output directory (default kvant-out)")
    g.add_argument("--org-name", default="", help="organisation name for reports")
    g.add_argument("--logo", help="PNG or JPEG logo for reports")
    g.add_argument("--encrypt", action="store_true",
                   help="seal outputs into an encrypted bundle (passphrase from KVANT_BUNDLE_PASSPHRASE or prompt)")
    g.add_argument("--label", default="", help="history label for trends and diffs")
    g.add_argument("--no-history", action="store_true", help="do not record this scan in the local history")
    g = p.add_argument_group("Pass or fail")
    _gate_args(g)
    g.add_argument("--baseline", default="", metavar="RESULT",
                   help="an earlier result JSON, or a scan number from the history: show what improved, regressed, "
                        "is new and was removed")
    g = p.add_argument_group("On screen")
    g.add_argument("--brief", action="store_true", help="no evidence block under each service")
    g.add_argument("-v", "--verbose", action="count", default=0,
                   help="INFO findings and every code row too")
    g.add_argument("-q", "--quiet", action="count", default=0,
                   help="no banner and no progress; twice (-qq): nothing but errors, for results written with -f")
    g.add_argument("--no-color", action="store_true", help="no colour")
    g.add_argument("--plain", action="store_true", help="no colour, ASCII only, no live progress")
    g = p.add_argument_group("Other")
    g.add_argument("--ai-endpoint", help="model endpoint for the summary and file hints (default: local Ollama)")
    g.add_argument("--ai-model", help="model name for --ai-endpoint")
    g.add_argument("--ai-remote", action="store_true",
                   help="allow a model endpoint on another host")


def _gate_args(p: argparse.ArgumentParser) -> None:
    from kvant import scoring

    p.add_argument("--require", default="", metavar="LEVEL",
                   help="fail unless every service meets LEVEL: no-high, pq-negotiated, pq-required or pq")
    p.add_argument("--fail-below", type=float, default=None, metavar="SCORE",
                   help=f"fail when the readiness score is under SCORE (0 to {scoring.top()})")


class _Help(argparse.HelpFormatter):
    """The standard help layout, given its width. Left to find the width itself, argparse loads the
    file-copying library and with it three compression libraries, on every run and not only for help."""

    def __init__(self, prog: str, **kw):
        if kw.get("width") is None:
            try:
                kw["width"] = os.get_terminal_size().columns - 2
            except (OSError, ValueError):
                try:
                    kw["width"] = int(os.environ.get("COLUMNS", "")) - 2
                except ValueError:
                    kw["width"] = 78
        super().__init__(prog, **kw)


class _SubParser(argparse.ArgumentParser):
    def __init__(self, **kw):
        kw.setdefault("formatter_class", _Help)
        super().__init__(**kw)


def parser(only: str | None = None) -> argparse.ArgumentParser:
    """The command line. With `only`, just that command is built: a scan does not pay for
    describing the other fifteen."""
    p = argparse.ArgumentParser(prog="kvant", description="KVANT Scanner - Post-Quantum Cryptography Scanner",
                                formatter_class=_Help)
    p.add_argument("--version", action="version", version=f"kvant {__version__}")
    sub = p.add_subparsers(dest="cmd", parser_class=_SubParser)
    if only in (None, "scan"):
        _scan_args(sub.add_parser("scan", help="scan targets (default command)"))
    if only in (None, "map"):
        _scan_args(sub.add_parser("map", help="map a domain: subdomains from certificate transparency and DNS, then check each"))
    if only in (None, "code"):
        _scan_args(sub.add_parser("code", help="check a folder or a git repository"))
    if only in (None, "update"):
        u = sub.add_parser("update", help="refresh data files (IANA registries and KVANT data)")
        u.add_argument("--registries-only", action="store_true")
    if only in (None, "web"):
        w = sub.add_parser("web", help="web console (127.0.0.1 by default)")
        w.add_argument("--host", default="127.0.0.1")
        w.add_argument("--port", type=int, default=0, help="default: an earlier console's port, else the next free one from 8787")
        w.add_argument("--result", help="result JSON to show instead of the history")
    if only in (None, "diff"):
        d = sub.add_parser("diff", help="new and changed findings against a git ref or an earlier result")
        d.add_argument("base", help="git ref (e.g. origin/main) or a result JSON file")
        d.add_argument("target", nargs="?", default=".", help="path to scan, or a second result JSON file")
        d.add_argument("--json", action="store_true")
    if only in (None, "ci"):
        c = sub.add_parser("ci", help="scan a path for CI: SARIF out; exit 0 pass, 2 fail, 3 inconclusive")
        c.add_argument("path", nargs="?", default=".")
        c.add_argument("--fail-on", default="high", help="severities that fail the run: high, medium, low or none")
        c.add_argument("--min-score", type=float, help=argparse.SUPPRESS)
        _gate_args(c)
        c.add_argument("--summary", default="", metavar="FILE",
                       help="append a Markdown summary to FILE (in GitHub Actions: $GITHUB_STEP_SUMMARY)")
        c.add_argument("--baseline", help="git ref; only findings new since it fail the run")
        c.add_argument("--sarif", default="kvant.sarif")
        c.add_argument("--cbom", default="")
        c.add_argument("--max-findings", type=int, default=0)
    if only in (None, "report"):
        r = sub.add_parser("report", help="write reports from a saved result JSON")
        r.add_argument("result")
        r.add_argument("-f", "--format", default="html")
        r.add_argument("-o", "--out", default="kvant-out")
        r.add_argument("--level", choices=("summary", "full"), default="full")
        r.add_argument("--org-name", default="")
        r.add_argument("--logo")
    if only in (None, "history"):
        h = sub.add_parser("history", help="list or show recorded scans")
        h.add_argument("action", nargs="?", choices=("list", "show", "export"), default="list")
        h.add_argument("id", nargs="?", type=int)
        h.add_argument("--label")
    if only in (None, "watch"):
        wt = sub.add_parser("watch", help="continuous mode: scan on an interval, diff, webhook on regressions")
        _scan_args(wt)
        wt.add_argument("--interval", default="24h", help="e.g. 30m, 6h, 1d")
        wt.add_argument("--webhook", action="append", default=[], help="https URL to notify on regressions")
        wt.add_argument("--once", action="store_true", help="one cycle (for cron or CI schedules)")
    if only in (None, "lab"):
        lb = sub.add_parser("lab", help="validation lab")
        lb.add_argument("action", choices=("compose", "verify", "targets", "listeners", "wait"))
        lb.add_argument("-o", "--out", default="lab/docker-compose.yml")
    if only in (None, "init-scope"):
        i = sub.add_parser("init-scope", help="write a scope file template")
        i.add_argument("file", nargs="?", default="scope.yml")
    if only in (None, "data"):
        dt = sub.add_parser("data", help="data files: check, path, sources, standards")
        dt.add_argument("action", choices=("check", "path", "sources", "standards", "versions"))
    if only in (None, "explain"):
        ex = sub.add_parser("explain", help="what a finding ID means, why it matters and which standards requirements apply")
        ex.add_argument("id", nargs="?", default="", help="a finding ID such as KVANT-TLS-KX-CLASSICAL; none lists every ID")
    if only in (None, "mcp"):
        m = sub.add_parser("mcp", help="MCP server on standard input and output, for AI assistants")
        m.add_argument("--scope", default="", help="scope file: the only targets the tools may scan")
        m.add_argument("--allow", action="append", default=[], metavar="TARGET",
                       help="allow this domain, host, CIDR or path (repeatable); used when there is no scope file")
    if only in (None, "decrypt"):
        dc = sub.add_parser("decrypt", help="open an encrypted report bundle")
        dc.add_argument("bundle")
        dc.add_argument("-o", "--out", default="kvant-out")
    return p


def main(argv: list[str] | None = None) -> int:
    import warnings

    # Scanned certificates often trip the library's deprecation warnings; they are findings, not errors.
    # (The library's own warning category is silenced where the library is loaded: artefacts/certs.py.)
    warnings.filterwarnings("ignore", module=r"kvant\..*")
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] not in COMMANDS and not argv[0].startswith("-"):
        argv.insert(0, "scan")
    elif argv and argv[0].startswith("-") and argv[0] not in ("-h", "--help", "--version"):
        argv.insert(0, "scan")
    from kvant import config

    for line in config.migrate_legacy():
        print(f"moved earlier data: {line}", file=sys.stderr)
    if not argv and sys.stdin.isatty() and sys.stdout.isatty():
        from kvant import menu
        from kvant.output import terminal

        return menu.run(terminal.console())
    known = bool(argv) and argv[0] in COMMANDS and not any(x in ("-h", "--help") for x in argv)
    p = parser(argv[0] if known else None)
    args = p.parse_args(argv)
    clock.mark("arguments")
    if not args.cmd:
        p.print_help()
        return 0
    try:
        return int(globals()["cmd_" + args.cmd.replace("-", "_")](args) or 0)
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return 130
    finally:
        clock.mark("output")
        clock.report()


# ---------------------------------------------------------------- scan
def _options(args, log):
    from kvant.pipeline import Options

    ai = {}
    if getattr(args, "ai_endpoint", None) or getattr(args, "ai_model", None):
        ai = {"enabled": True, "endpoint": args.ai_endpoint or "", "model": args.ai_model or "",
              "sensitive": not args.ai_remote}
    return Options(targets=args.targets, scope_file=args.scope or "", concurrency=max(0, getattr(args, "concurrency", 0) or 0),
                   per_target=max(0, getattr(args, "per_target", 0) or 0),
                   rate=max(0.0, getattr(args, "rate", 0.0) or 0.0),
                   ports=[int(x) for x in args.ports.split(",") if x.strip()],
                   all_ports=args.all_ports, enumerate=args.enumerate, discover=args.discover,
                   standards=[s for s in args.standards.split(",") if s], max_files=args.max_files, ai=ai, log=log,
                   full=bool(getattr(args, "full", False)), ca_file=getattr(args, "ca_file", "") or "",
                   insecure=bool(getattr(args, "insecure", False)),
                   third_party=bool(getattr(args, "third_party", False)), resolve=_resolve_arg(getattr(args, "resolve", [])))


def _resolve_arg(items: list[str]) -> dict[str, list[str]]:
    import ipaddress

    out: dict[str, list[str]] = {}
    for it in items:
        name, _, ips = it.partition("=")
        addrs = [x.strip() for x in ips.split(",") if x.strip()]
        for a in addrs:
            ipaddress.ip_address(a)
        if name and addrs:
            out[name.strip().lower().rstrip(".")] = addrs
    return out


class _Silent:
    """Stands in for the terminal with -qq: only errors are written, to standard error, and the
    terminal renderer is never loaded."""

    is_terminal = False

    def print(self, *parts, **_kw) -> None:
        print(*[str(p) for p in parts], file=sys.stderr)


def _silent(args) -> bool:
    return int(getattr(args, "quiet", 0) or 0) >= 2


def _console(args):
    if _silent(args):
        return _Silent()
    from kvant.output import terminal

    return terminal.console(no_color=args.no_color, plain=bool(getattr(args, "plain", False)))


def _scan(args, c):
    from kvant import pipeline

    extra = ["@" + f for f in getattr(args, "targets_file", None) or []]
    if extra:
        args.targets = list(args.targets) + extra
        args.targets_file = []
    if not args.targets and not args.scope:
        c.print("Nothing to scan: give targets or --scope", markup=False)
        return None
    if _silent(args):
        r = pipeline.Scan(_options(args, lambda _line: None)).run()
    else:
        from kvant.output import terminal

        progress = terminal.Progress(c, enabled=not args.quiet, verbose=0 if args.quiet else args.verbose)
        opts = _options(args, progress.log)
        opts.progress = progress
        scan = pipeline.Scan(opts)
        with progress:
            r = scan.run()
    if not args.no_history:
        from kvant import history

        try:
            r.settings["trend"] = history.trend(args.label or None) + [(r.started, r.summary["overall"]["score"])] \
                if r.summary.get("overall", {}).get("score") is not None else history.trend(args.label or None)
            r.settings["scan_id"] = history.save(r, args.label)
        except Exception as e:  # noqa: BLE001 - history is a convenience, never blocks results
            c.print(f"History not saved: {type(e).__name__}", markup=False)
    clock.mark("history")
    if not _silent(args):
        terminal.summary(c, r, args.verbose, brief=args.brief)
    return r


def run_scan(targets: list[str], c, *, discover: bool = False, verbose: int = 0):
    """One scan from the menu: targets as typed, defaults otherwise, recorded in the history."""
    ns = parser().parse_args(["scan", *targets])
    ns.discover = discover or None
    ns.verbose = verbose
    return _scan(ns, c)


def write_outputs(r, formats, out: Path, org_name="", logo=None, level="full") -> list[Path]:
    from kvant.output.files import write_private

    written = []
    for f in formats:
        if f == "json":
            written.append(write_private(out / "kvant-result.json", r.to_json()))
        elif f == "jsonl":
            from kvant.output import tabular

            written.append(write_private(out / "kvant-result.jsonl", tabular.jsonl(r)))
        elif f == "badge":
            from kvant.output import charts

            o = r.summary.get("overall", {})
            written.append(write_private(out / "kvant-badge.svg", charts.badge(o.get("score"), o.get("band", ""))))
        elif f == "cbom":
            from kvant.output import cbom

            written.append(write_private(out / "kvant-cbom.cdx.json", json.dumps(cbom.build(r), indent=2)))
        elif f == "cbom-xml":
            from kvant.output import cbom

            written.append(write_private(out / "kvant-cbom.cdx.xml", cbom.to_xml(cbom.build(r))))
        elif f == "sarif":
            from kvant.output import sarif

            written.append(write_private(out / "kvant.sarif", json.dumps(sarif.build(r), indent=2)))
        elif f == "csv":
            from kvant.output import tabular

            written.append(write_private(out / "kvant-findings.csv", tabular.findings_csv(r)))
            written.append(write_private(out / "kvant-assets.csv", tabular.assets_csv(r)))
        elif f == "html":
            from kvant.output import report

            written.append(write_private(out / "kvant-report.html",
                                         report.html(r, org_name=org_name, logo=logo, level=level)))
        else:
            raise ValueError(f"unknown format {f}; choose from {', '.join(FORMATS)}")
    return written


def _passphrase() -> str:
    pw = os.environ.get("KVANT_BUNDLE_PASSPHRASE")
    if pw:
        return pw
    if not sys.stdin.isatty():
        raise ValueError("set KVANT_BUNDLE_PASSPHRASE to encrypt without a terminal")
    import getpass

    a, b = getpass.getpass("Bundle passphrase: "), getpass.getpass("Repeat: ")
    if a != b:
        raise ValueError("passphrases differ")
    return a


def cmd_map(args) -> int:
    args.discover = True
    return cmd_scan(args)


def cmd_code(args) -> int:
    from kvant.targets import classify_target

    if not args.targets and not args.targets_file:
        print("kvant code: give a folder or a git repository", file=sys.stderr)
        return 1
    for t in args.targets:
        kind, value = classify_target(t)
        if kind not in ("path", "repo", "list") or (kind == "path" and not Path(value).expanduser().exists()):
            print(f"kvant code: not a folder or a git repository: {t}", file=sys.stderr)
            return 1
    return cmd_scan(args)


def cmd_scan(args) -> int:
    silent = _silent(args)
    c = _console(args)
    if not silent:
        from kvant.output import terminal
    if not args.quiet:
        terminal.banner(c)
        terminal.first_run_notice(c)
    r = _scan(args, c)
    if r is None:
        return 1
    formats = list(REPORT_FORMATS[args.report]) if args.report else []
    formats += [f.strip() for f in args.format.split(",") if f.strip() and f.strip() not in formats]
    if formats:
        out = Path(args.out)
        try:
            files = write_outputs(r, formats, out, args.org_name, args.logo, args.report or "full")
        except ValueError as e:
            c.print(str(e), markup=False)
            return 1
        if args.encrypt:
            from kvant.output.bundle import seal
            from kvant.output.files import write_private

            try:
                blob = seal(files, _passphrase())
            except ValueError as e:
                c.print(str(e), markup=False)
                return 1
            bundle = write_private(out / "kvant-bundle.kvantenc", blob)
            for f in files:
                f.unlink()
            files = [bundle]
    else:
        files = []
    code = 0
    try:
        if args.baseline and not silent:
            from kvant import history

            terminal.diff(c, history.diff(_baseline(args.baseline), r))
        if args.require or args.fail_below is not None:
            from kvant import gate
            from kvant import strings as S

            outcome, fails, open_q = gate.decide(r, gate.Rules(require=args.require, min_score=args.fail_below))
            what = ", ".join(x for x in (
                S.t("gate.require", level=args.require) if args.require else "",
                S.t("gate.floor", n=f"{args.fail_below:g}") if args.fail_below is not None else "") if x)
            if not silent:
                terminal.gate(c, outcome, fails, open_q, what)
            code = gate.exit_code(outcome)
    except (ValueError, OSError, KeyError) as e:
        c.print(str(e), markup=False)
        return 1
    if not args.quiet:
        terminal.footer(c, files, r.settings.get("scan_id"))
    elif files and not silent:
        c.print(f"Saved {', '.join(str(f) for f in files)}", markup=False)
    return code


def _baseline(ref: str):
    """An earlier result: a JSON file, or a scan number from the history."""
    from kvant import history
    from kvant.model import ScanResult

    if ref.isdigit():
        try:
            return history.get(int(ref))
        except KeyError:
            raise ValueError(f"no scan {ref} in the history") from None
    return ScanResult.from_json(Path(ref).read_text(encoding="utf-8"))


# ---------------------------------------------------------------- others
def cmd_update(args) -> int:
    from kvant import update

    return update.run(registries_only=args.registries_only)


def cmd_web(args) -> int:
    from kvant.web import app

    if not args.port and args.host == "127.0.0.1" and not args.result:
        url = app.existing_console()
        if url:
            print(f"KVANT web console already running on {url}")
            import webbrowser

            webbrowser.open(url)
            return 0
    port = args.port or app.free_port(args.host)
    return app.serve(args.host, port, args.result)


def _scan_tree(path: Path):
    from kvant.pipeline import Options, Scan

    s = Scan(Options(targets=[str(path)]))
    return s.run()


def _tree_at(ref: str, repo: Path, dest: Path) -> Path:
    import subprocess  # nosec B404
    import tarfile
    import tempfile

    from kvant.artefacts.archive import extract_selected

    with tempfile.TemporaryFile() as tf:
        subprocess.run(["git", "-C", str(repo), "archive", "--format=tar", ref],  # noqa: S603 S607  # nosec B603 B607
                       check=True, stdout=tf, timeout=300)
        tf.seek(0)
        with tarfile.open(fileobj=tf, mode="r|") as t:
            extract_selected(t, dest, lambda n: True, 64 * 1024 * 1024, 4 * 1024 * 1024 * 1024)
    return dest


def _relocate(r, root: Path):
    for f in r.findings:
        for e in f.evidence:
            e.location = e.location.replace(str(root) + os.sep, "").replace(str(root), "")
    return r


def diff_ref(ref: str, path: Path):
    import tempfile

    from kvant import history

    with tempfile.TemporaryDirectory(prefix="kvant-base-") as td:
        old = _relocate(_scan_tree(_tree_at(ref, path, Path(td))), Path(td))
    new = _relocate(_scan_tree(path), path.resolve())
    return history.diff(old, new), new


def cmd_diff(args) -> int:
    from kvant import history
    from kvant.model import ScanResult

    if args.base.endswith(".json"):
        old = ScanResult.from_json(Path(args.base).read_text(encoding="utf-8"))
        new = ScanResult.from_json(Path(args.target).read_text(encoding="utf-8"))
        d = history.diff(old, new)
    else:
        d, _ = diff_ref(args.base, Path(args.target))
    if args.json:
        print(json.dumps(d, indent=2, default=str))
    else:
        print(f"score {d['score_old']} -> {d['score_new']}")
        for k in ("regressed", "new", "improved", "removed"):
            print(f"{k}: {len(d[k])}")
            for x in d[k][:50]:
                print(f"  {x['verdict']:<10} {x['title'][:90]}  {x['location'][:60]}"
                      + (f"  (was {x['was']})" if x.get("was") else ""))
    from kvant import gate

    return gate.exit_code(gate.FAIL if d["regressions"] else gate.PASS)


def cmd_ci(args) -> int:
    from kvant import gate
    from kvant.output import cbom, sarif
    from kvant.output.files import write_private

    path = Path(args.path)
    d = None
    if args.baseline:
        d, r = diff_ref(args.baseline, path)
    else:
        r = _relocate(_scan_tree(path), path.resolve())
    write_private(args.sarif, json.dumps(sarif.build(r), indent=2))
    if args.cbom:
        write_private(args.cbom, json.dumps(cbom.build(r), indent=2))
    fail_on = [] if args.fail_on.strip().lower() == "none" else [v.strip() for v in args.fail_on.split(",") if v.strip()]
    floor = args.fail_below if args.fail_below is not None else args.min_score
    rules = gate.Rules(fail_on=fail_on, min_score=floor, require=args.require, new_only=bool(args.baseline),
                       max_findings=args.max_findings)
    try:
        outcome, fails, open_q = gate.decide(r, rules, d)
    except ValueError as e:
        print(str(e), file=sys.stderr)
        return 1
    from kvant import strings as S

    score = (r.summary.get("overall") or {}).get("score")
    print(S.t("gate.ci", score="-" if score is None else f"{score:g}", n=r.summary.get("counted", 0), path=args.sarif))
    for x in fails:
        print(f"{S.t('gate.fail')}  {x}")
    for x in open_q:
        print(f"{S.t('gate.inconclusive')}  {x}")
    print(S.t(f"gate.{outcome}"))
    if args.summary:
        from kvant.output import report

        with open(args.summary, "a", encoding="utf-8") as fh:
            fh.write(report.job_summary(r, outcome, fails, open_q, d))
    return gate.exit_code(outcome)


def cmd_report(args) -> int:
    from kvant.model import ScanResult

    r = ScanResult.from_json(Path(args.result).read_text(encoding="utf-8"))
    files = write_outputs(r, [f.strip() for f in args.format.split(",") if f.strip()], Path(args.out),
                          args.org_name, args.logo, args.level)
    print("written: " + ", ".join(str(f) for f in files))
    return 0


def cmd_history(args) -> int:
    from kvant import history

    if args.action == "list":
        for row in history.listing(args.label):
            print(f"{row['id']:>5}  {row['started']}  {str(row['score']):>6}  {row['label'] or '-':<12} "
                  f"{' '.join(row['targets'])[:80]}")
        return 0
    if args.id is None:
        print("give a scan id", file=sys.stderr)
        return 2
    r = history.get(args.id)
    if args.action == "export":
        print(r.to_json())
    else:
        from kvant.output import terminal

        terminal.summary(terminal.console(), r, 1)
    return 0


def _interval(s: str) -> int:
    units = {"s": 1, "m": 60, "h": 3600, "d": 86400}
    if s[-1] in units and s[:-1].isdigit():
        return int(s[:-1]) * units[s[-1]]
    if s.isdigit():
        return int(s)
    raise ValueError(f"bad interval {s}")


def cmd_watch(args) -> int:
    from kvant import config, history, webhooks
    from kvant.output import terminal

    c = _console(args)
    if not args.quiet:
        terminal.banner(c)
        terminal.first_run_notice(c)
    label = args.label or "watch:" + ",".join(args.targets or [args.scope or ""])[:80]
    args.label = label
    hooks = list(args.webhook) + list(config.load().get("webhooks", []) or [])
    every = _interval(args.interval)
    while True:
        prev = history.previous(label)
        r = _scan(args, c)
        if r is None:
            return 2
        if prev is not None:
            d = history.diff(prev, r)
            c.print(f"Since the previous scan: {len(d['regressed'])} regressed, {len(d['new'])} new, "
                    f"{len(d['improved'])} improved, {len(d['removed'])} removed", markup=False)
            if d["regressions"] and hooks:
                errs = webhooks.send(hooks, {"event": "regression", "tool": f"kvant {__version__}", "label": label,
                                             "score_old": d["score_old"], "score_new": d["score_new"],
                                             "regressions": d["regressions"][:100]})
                for e in errs:
                    c.print(f"Webhook {e}", markup=False)
        if args.once:
            return 0
        time.sleep(every)


def cmd_lab(args) -> int:
    from kvant import lab
    from kvant.pipeline import Options, run

    if args.action == "compose":
        p = Path(args.out)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(lab.compose(), encoding="utf-8")
        print(f"written {p}")
        return 0
    if args.action == "targets":
        print("\n".join(lab.targets()))
        return 0
    if args.action == "wait":
        late = lab.wait()
        for hp in late:
            print(f"not answering: {hp}", file=sys.stderr)
        return 1 if late else 0
    if args.action == "listeners":
        print("\n".join(lab.listeners()))
        return 0
    r = run(Options(targets=lab.targets(), resolve=lab.resolve()))
    ok, rows = lab.verify(r)
    for row in rows:
        print(f"{'ok  ' if row['ok'] else 'FAIL'}  {row['service']:<18} {row['check'][:38]:<38} "
              f"expected {row['expected']:<28} got {row['got']}")
    print("lab verified" if ok else "lab verification FAILED")
    return 0 if ok else 1


def cmd_init_scope(args) -> int:
    from kvant.scope import SCOPE_TEMPLATE

    p = Path(args.file)
    if p.exists():
        print(f"{p} exists; not overwritten", file=sys.stderr)
        return 2
    p.write_text(SCOPE_TEMPLATE, encoding="utf-8")
    print(f"written {p}")
    return 0


def cmd_explain(args) -> int:
    import shutil
    import textwrap

    from kvant import catalogue

    if not args.id:
        for fid, e in catalogue.entries().items():
            print(f"{fid:<34} {e['title']}")
        return 0
    text = catalogue.explain(args.id)
    if text is None:
        print(f"No finding with the ID {args.id}. Run kvant explain to list them.", file=sys.stderr)
        return 2
    width = min(shutil.get_terminal_size((100, 24)).columns, 100)
    for line in text.split("\n"):
        indent = "    " if line.startswith("  ") else ""
        print(textwrap.fill(line, width=width, subsequent_indent=indent, break_long_words=False,
                            break_on_hyphens=False) if line else "")
    return 0


def cmd_data(args) -> int:
    from kvant import datastore, standards

    if args.action == "check":
        problems = datastore.validate_all()
        for x in problems:
            print(x)
        print("data ok" if not problems else f"{len(problems)} problem(s)")
        return 1 if problems else 0
    if args.action == "path":
        print(f"bundled: {datastore.BUNDLED}\nuser:    {datastore.user_dir()}")
        return 0
    if args.action == "sources":
        for sid, s in sorted(datastore.sources().items()):
            print(f"{sid:<28} {s['retrieved']}  {s['url']}")
        return 0
    if args.action == "versions":
        for k, v in datastore.versions().items():
            print(f"{k:<32} {v}")
        return 0
    stds, reqs = standards.catalogue()
    for sid, s in sorted(stds.items()):
        n = sum(1 for r in reqs if r["standard"] == sid)
        print(f"{sid:<18} {s['name']:<32} {s.get('version', ''):<28} {n} requirement(s)")
    return 0


def cmd_mcp(args) -> int:
    from kvant import mcp
    from kvant.scope import Scope

    scope = Scope.load(args.scope) if args.scope else Scope.from_targets(args.allow) if args.allow else None
    return mcp.serve(scope)


def cmd_decrypt(args) -> int:
    import getpass

    from kvant.output.bundle import open_bundle

    pw = os.environ.get("KVANT_BUNDLE_PASSPHRASE") or getpass.getpass("Bundle passphrase: ")
    files = open_bundle(Path(args.bundle).read_bytes(), pw, Path(args.out))
    print("written: " + ", ".join(str(f) for f in files))
    return 0


if __name__ == "__main__":
    sys.exit(main())
