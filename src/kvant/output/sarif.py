"""SARIF 2.1.0 for findings located in files (code, configuration, keys,
dependency manifests, binaries)."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

from kvant import __version__, catalogue
from kvant.model import COUNTED, VERDICT_LABEL, ScanResult

LEVEL = {"weak": "error", "vulnerable": "warning", "unknown": "note"}
FILE_KINDS = ("file", "config", "dependency", "binary", "certificate")


def _artifact_uri(asset: Any, path: str) -> str:
    root = asset.tags.get("root", "")
    if not root:
        return path
    try:
        rel = os.path.relpath(root, Path.cwd())
    except ValueError:
        return path
    if rel == "." or rel.startswith(".."):
        return path
    rel = Path(rel).as_posix().rstrip("/")
    if asset.type == "file":
        return rel
    return rel + "/" + path


def build(result: ScanResult, include_informational: bool = False) -> dict[str, Any]:
    assets = {a.id: a for a in result.assets}
    rules: dict[str, dict[str, Any]] = {}
    results = []
    for f in result.findings:
        if f.verdict not in LEVEL or (f.status != COUNTED and not include_informational):
            continue
        a = assets.get(f.asset_id)
        if not a or a.type not in ("repository", "file"):
            continue
        ev = next((e for e in f.evidence if e.kind in FILE_KINDS), None)
        if ev is None:
            continue
        m = re.match(r"^(.*?)(?::(\d+))?$", ev.location)
        path, line = m.group(1), int(m.group(2) or 1)
        rid = f.rule_id or f.classification.rule
        if rid not in rules:
            entry = catalogue.get(rid) or {}
            rules[rid] = {"id": rid, "name": re.sub(r"[^A-Za-z0-9]", "", rid.title()) or "Rule",
                          "shortDescription": {"text": entry.get("title") or f.classification.reason[:200] or rid},
                          "fullDescription": {"text": " ".join(x for x in (entry.get("means"), entry.get("why")) if x)
                                              or f.classification.reason},
                          "help": {"text": entry.get("why") or rid},
                          "helpUri": "https://github.com/ferlosec/kvant-scanner/blob/main/docs/findings.md",
                          "properties": {"tags": ["cryptography", "post-quantum", f.dimension]}}
        msg = (f"{VERDICT_LABEL[f.verdict]}: {f.classification.algorithm}. {f.classification.reason}"
               + (f" {f.why}" if f.why else "")
               + (f" {f.best_effort}" if f.best_effort else ""))
        results.append({
            "ruleId": rid, "level": LEVEL[f.verdict] if f.status == COUNTED else "note",
            "message": {"text": msg[:1000]},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": _artifact_uri(a, path)},
                "region": {"startLine": max(line, 1)}}}],
            "partialFingerprints": {"kvantFindingId/v1": f.id},
            "properties": {"verdict": f.verdict, "dimension": f.dimension, "status": f.status,
                           "context": f.context.reasons[:3],
                           "standards": [s["requirement"] for s in f.standards][:10]},
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "KVANT Scanner", "version": __version__,
                                      "informationUri": "https://github.com/ferlosec/kvant-scanner",
                                      "rules": list(rules.values())}},
                  "results": results}],
    }
