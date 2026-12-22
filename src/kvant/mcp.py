"""MCP server on standard input and output: `kvant mcp`.

Speaks JSON-RPC 2.0, one message per line, as the Model Context Protocol's stdio
transport describes. Written against the public specification; no SDK.

An assistant decides what to call, so the server decides what it may touch. The
scanning tools only work inside a scope given when the server starts
(`--scope FILE` or `--allow TARGET`). Anything else is refused and the refusal is
returned as the tool's answer. The rate limits of that scope apply.
"""

from __future__ import annotations

import contextlib
import copy
import json
import sys
from pathlib import Path
from typing import Any, TextIO

from kvant import __version__, history, view
from kvant.model import COUNTED, VERDICT_LABEL, ScanResult
from kvant.scope import Scope

PROTOCOLS = ("2025-06-18", "2025-03-26", "2024-11-05")
MAX_FINDINGS = 200


class ToolError(Exception):
    pass


def _str(desc: str) -> dict[str, Any]:
    return {"type": "string", "description": desc}


TOOLS: list[dict[str, Any]] = [
    {"name": "scan_endpoint",
     "description": "Check one TLS, STARTTLS or SSH endpoint for post-quantum readiness with standard handshakes. "
                    "Returns verdict, score, key exchange (supported, negotiated, preferred, fallback), "
                    "certificate and the evidence for each finding. The target must be inside the server's scope.",
     "inputSchema": {"type": "object", "required": ["target"], "additionalProperties": False, "properties": {
         "target": _str("host, host:port or URL"),
         "full": {"type": "boolean", "description": "enumerate every group, protocol and cipher suite (slower)"}}}},
    {"name": "map_domain",
     "description": "Find a domain's hosts from certificate transparency and DNS, then check each one. "
                    "The domain must be inside the server's scope.",
     "inputSchema": {"type": "object", "required": ["domain"], "additionalProperties": False,
                     "properties": {"domain": _str("registered domain, for example example.com")}}},
    {"name": "scan_code",
     "description": "Check a folder or repository on this machine for cryptography in code, configuration, keys and "
                    "dependencies. Findings carry file and line. The path must be inside the server's scope.",
     "inputSchema": {"type": "object", "required": ["path"], "additionalProperties": False,
                     "properties": {"path": _str("folder on this machine")}}},
    {"name": "compare",
     "description": "Compare two recorded scans: what improved, regressed, is new and was removed.",
     "inputSchema": {"type": "object", "required": ["earlier", "later"], "additionalProperties": False, "properties": {
         "earlier": {"type": "integer", "description": "scan number"},
         "later": {"type": "integer", "description": "scan number"}}}},
    {"name": "get_cbom",
     "description": "The CycloneDX 1.6 cryptographic bill of materials for a recorded scan.",
     "inputSchema": {"type": "object", "additionalProperties": False, "properties": {
         "scan": {"type": "integer", "description": "scan number; the latest when left out"}}}},
]


def brief(r: ScanResult) -> dict[str, Any]:
    """A scan result small enough to read: scores, one row per asset, the findings that count with their evidence."""
    o = r.summary.get("overall", {})
    by_asset: dict[str, list] = {}
    for f in r.findings:
        by_asset.setdefault(f.asset_id, []).append(f)
    checked, skipped = view.split_checked(r)
    assets = []
    for a in checked:
        fs = by_asset.get(a.id, [])
        kx, fallback = view.key_exchange(a, fs)
        key, sig = view.certificate(a, fs)
        b = view.backends(a)
        assets.append({"id": a.id, "name": a.name, "type": a.type, "verdict": VERDICT_LABEL[a.verdict],
                       "score": a.score.get("score"), "key_exchange_negotiated": kx, "key_exchange_fallback": fallback,
                       "certificate_key": key, "certificate_signature": sig,
                       "backends_post_quantum": f"{b[0]} of {b[1]}" if b else None,
                       "harvest_now_decrypt_later": (a.risk.get("hndl") or {}).get("level")})
    counted = [f for f in r.findings if f.status == COUNTED]
    names = {a.id: a.name for a in r.assets}
    findings = [{"id": f.rule_id, "asset": names.get(f.asset_id, f.asset_id), "verdict": VERDICT_LABEL[f.verdict],
                 "title": f.title, "reaches": "legacy clients only" if f.tier == "offered" else "current clients",
                 "found": f.classification.reason, "why": f.why,
                 "evidence": [{"kind": e.kind, "where": e.location, "excerpt": e.excerpt} for e in f.evidence[:3]]}
                for f in counted[:MAX_FINDINGS]]
    return {
        "scan": r.settings.get("scan_id"), "targets": r.targets, "started": r.started,
        "readiness": {"score": o.get("score"), "of": o.get("max"), "band": o.get("band"),
                      "requirements_met": o.get("met"), "requirements": o.get("total"),
                      "subscores": {d["name"]: d["score"] for d in (o.get("dimensions") or {}).values()},
                      "standards": {d["name"]: f"{d['met']} of {d['total']}"
                                    for d in (o.get("standards") or {}).values()}},
        "harvest_now_decrypt_later": (r.summary.get("hndl") or {}).get("level"),
        "assets": assets,
        "not_checked": [{"name": a.name, "reason": why} for a, why in skipped],
        "findings": findings, "findings_total": len(counted),
        "refused": r.refused, "errors": r.errors,
        "deadlines": [{"standard": d["name"], "date": d.get("date"), "left": d["when"], "assets": d["all_assets"],
                       "requirement": d["text"]} for d in view.deadline_rows(r)],
    }


class Server:
    def __init__(self, scope: Scope | None):
        self.scope = scope

    # ------------------------------------------------------------ tools
    def _scan(self, targets: list[str], *, discover: bool = False, full: bool = False) -> dict[str, Any]:
        from kvant import pipeline

        if self.scope is None:
            raise ToolError("This server was started without a scope, so it scans nothing. "
                            "Start it with: kvant mcp --scope FILE, or kvant mcp --allow TARGET")
        opts = pipeline.Options(targets=targets, scope=copy.deepcopy(self.scope), discover=discover or None, full=full)
        r = pipeline.Scan(opts).run()
        if r.refused and not r.assets:
            raise ToolError("Out of scope, not scanned: "
                            + "; ".join(f"{x['target']} ({x['reason']})" for x in r.refused))
        with contextlib.suppress(Exception):  # history is a convenience and never blocks an answer
            r.settings["scan_id"] = history.save(r, "mcp")
        return brief(r)

    def scan_endpoint(self, target: str, full: bool = False) -> dict[str, Any]:
        return self._scan([target], full=bool(full))

    def map_domain(self, domain: str) -> dict[str, Any]:
        return self._scan([domain], discover=True)

    def scan_code(self, path: str) -> dict[str, Any]:
        p = Path(path).expanduser()
        if not p.exists():
            raise ToolError(f"No such path: {path}")
        return self._scan([str(p.resolve())])

    def compare(self, earlier: int, later: int) -> dict[str, Any]:
        try:
            return history.diff(history.get(int(earlier)), history.get(int(later)))
        except KeyError as e:
            raise ToolError(f"No recorded scan {e.args[0]}") from None

    def get_cbom(self, scan: int | None = None) -> dict[str, Any]:
        from kvant.output import cbom

        if scan is None:
            rows = history.listing(limit=1)
            if not rows:
                raise ToolError("No recorded scans")
            scan = rows[0]["id"]
        try:
            return cbom.build(history.get(int(scan)))
        except KeyError:
            raise ToolError(f"No recorded scan {scan}") from None

    # ------------------------------------------------------------ protocol
    def handle(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        mid, method, params = msg.get("id"), msg.get("method"), msg.get("params") or {}
        if "id" not in msg:
            return None  # a notification: nothing to answer

        def ok(result: Any) -> dict[str, Any]:
            return {"jsonrpc": "2.0", "id": mid, "result": result}

        def err(code: int, text: str) -> dict[str, Any]:
            return {"jsonrpc": "2.0", "id": mid, "error": {"code": code, "message": text}}

        if method == "initialize":
            want = params.get("protocolVersion")
            return ok({"protocolVersion": want if want in PROTOCOLS else PROTOCOLS[0],
                       "capabilities": {"tools": {}},
                       "serverInfo": {"name": "kvant", "title": "KVANT Scanner", "version": __version__},
                       "instructions": "Post-quantum cryptography scanner. Scans stay inside the scope the server "
                                       "was started with. Inconclusive means not decided, never not supported."})
        if method == "ping":
            return ok({})
        if method == "tools/list":
            return ok({"tools": TOOLS})
        if method == "tools/call":
            name, args = params.get("name"), params.get("arguments") or {}
            spec = next((t for t in TOOLS if t["name"] == name), None)
            if spec is None:
                return err(-32602, f"Unknown tool: {name}")
            props = spec["inputSchema"]["properties"]
            bad = [k for k in args if k not in props] + [k for k in spec["inputSchema"].get("required", []) if k not in args]
            if bad:
                return err(-32602, f"Bad arguments for {name}: {', '.join(bad)}")
            try:
                out = getattr(self, name)(**args)
            except ToolError as e:
                return ok({"content": [{"type": "text", "text": str(e)}], "isError": True})
            except Exception as e:  # noqa: BLE001 - a tool failure is an answer, the server keeps running
                return ok({"content": [{"type": "text", "text": f"{name} failed: {type(e).__name__}: {e}"}],
                           "isError": True})
            return ok({"content": [{"type": "text", "text": json.dumps(out, indent=1, default=str)}],
                       "structuredContent": out, "isError": False})
        return err(-32601, f"Method not found: {method}")


def serve(scope: Scope | None, stdin: TextIO | None = None, stdout: TextIO | None = None) -> int:
    stdin, stdout = stdin or sys.stdin, stdout or sys.stdout
    server = Server(scope)
    for line in stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
            if not isinstance(msg, dict):
                raise ValueError("not an object")
        except ValueError:
            reply: dict[str, Any] | None = {"jsonrpc": "2.0", "id": None,
                                             "error": {"code": -32700, "message": "Parse error"}}
        else:
            reply = server.handle(msg)
        if reply is not None:
            stdout.write(json.dumps(reply, default=str) + "\n")
            stdout.flush()
    return 0
