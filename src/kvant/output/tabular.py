"""CSV exports of findings and assets."""

from __future__ import annotations

import csv
import io

from kvant.model import ScanResult


def _csv_safe(v: str) -> str:
    """Spreadsheet formula injection guard."""
    return "'" + v if v[:1] in ("=", "+", "-", "@", "\t", "\r") else v


def _w(rows: list[dict], fields: list[str]) -> str:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=fields, extrasaction="ignore")
    w.writeheader()
    for r in rows:
        w.writerow({k: _csv_safe(v) if isinstance(v, str) else v for k, v in r.items()})
    return buf.getvalue()


def findings_csv(result: ScanResult) -> str:
    assets = {a.id: a for a in result.assets}
    rows = []
    for f in result.findings:
        a = assets.get(f.asset_id)
        e = f.evidence[0] if f.evidence else None
        rows.append({"id": f.id, "rule_id": f.rule_id, "asset": a.name if a else f.asset_id,
                     "verdict": f.verdict, "status": f.status, "dimension": f.dimension, "title": f.title,
                     "algorithm": f.classification.algorithm, "reason": f.classification.reason,
                     "rule": f.classification.rule, "sources": " ".join(f.classification.sources),
                     "evidence_kind": e.kind if e else "", "evidence_location": e.location if e else "",
                     "evidence_excerpt": e.excerpt if e else "", "agility": f.agility,
                     "standards": " ".join(s["requirement"] for s in f.standards),
                     "why": f.why, "best_effort": f.best_effort})
    return _w(rows, list(rows[0].keys()) if rows else ["id"])


def assets_csv(result: ScanResult) -> str:
    rows = []
    for a in result.assets:
        rows.append({"id": a.id, "type": a.type, "name": a.name, "source": a.source, "system": a.system, "environment": a.environment,
                     "exposure": a.exposure, "third_party": a.third_party, "verdict": a.verdict,
                     "score": a.score.get("score"), "band": a.score.get("band", ""),
                     "hndl": a.risk.get("hndl", {}).get("level", ""),
                     "time_to_risk": a.risk.get("time_to_risk", {}).get("status", ""),
                     "scan_status": a.scan_status,
                     "software": " ".join(f"{s['id']}/{s.get('version') or '?'}" for s in a.software)})
    return _w(rows, list(rows[0].keys()) if rows else ["id"])


def jsonl(result: ScanResult) -> str:
    """One JSON object per line: a scan record, then every asset, then every finding."""
    import json

    d = result.to_dict()
    head = {k: v for k, v in d.items() if k not in ("assets", "findings")}
    lines = [json.dumps({"record": "scan", **head}, default=str)]
    lines += [json.dumps({"record": "asset", **a}, default=str) for a in d["assets"]]
    lines += [json.dumps({"record": "finding", **f}, default=str) for f in d["findings"]]
    return "\n".join(lines) + "\n"
