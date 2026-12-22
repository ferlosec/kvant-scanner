# Outputs and integration

## Output formats

`kvant TARGET -f FORMATS -o DIR` writes any of these. `--report full` writes all of them.

| Format | File | What it is |
| --- | --- | --- |
| `json` | `kvant-result.json` | The whole result: assets, findings, evidence, scores, deadlines. |
| `jsonl` | `kvant-result.jsonl` | One object per line: a `scan` record, then each `asset`, then each `finding`. |
| `csv` | `kvant-findings.csv`, `kvant-assets.csv` | Tables for spreadsheets. Cells are guarded against formula injection. |
| `sarif` | `kvant.sarif` | SARIF 2.1.0 for findings located in files. |
| `cbom` | `kvant-cbom.cdx.json` | CycloneDX 1.6 cryptographic bill of materials, JSON. |
| `cbom-xml` | `kvant-cbom.cdx.xml` | The same CBOM as XML. |
| `html` | `kvant-report.html` | One self-contained file. No scripts, no outside requests. |
| `badge` | `kvant-badge.svg` | The readiness score as a badge. |

Files are written owner-only. `--encrypt` seals them into one encrypted bundle.

## Baseline diff

```
kvant example.com --baseline kvant-out/kvant-result.json
kvant example.com --baseline 12          # scan 12 from the history
kvant diff old.json new.json
kvant diff origin/main .                 # code: compare against a git ref
```

Findings are listed as improved, regressed, new or removed, with the score change.

## Pass and fail

```
kvant example.com --require pq-negotiated
kvant example.com --fail-below 525
kvant ci . --require no-high --fail-below 400
```

`--require` takes a level from `data/scoring.yaml`:

| Level | Every service must |
| --- | --- |
| `no-high` | give current clients no broken algorithm or protocol |
| `pq-negotiated` | negotiate post-quantum key exchange with current clients |
| `pq-required` | meet `pq-negotiated` and refuse clients that offer only classical key exchange |
| `pq` | be post-quantum in key exchange, authentication and certificates |

`kvant ci --fail-on` takes severities: `high` (the default), `medium`, `low`, or `none`.

Exit codes:

| Code | Meaning |
| --- | --- |
| 0 | pass |
| 2 | fail: the evidence shows a level or score was missed |
| 3 | not determined: nothing failed, but a service could not be decided or checked |
| 1 | the command could not run (bad option, unreadable file) |

A probe that timed out makes the run not determined (exit 3). It does not count as a pass or a fail.

## GitHub Action

```yaml
- uses: actions/checkout@v5
  with:
    fetch-depth: 0
- uses: ferlosec/kvant-scanner@v0.1.0
  with:
    path: .
    require: no-high
    fail-below: "400"
    baseline: origin/main
```

The action writes SARIF (uploaded to code scanning unless `upload-sarif: "false"`), a CycloneDX CBOM and a job
summary with the result, the four-sentence summary, the services and the findings. Its `exit-code` output carries 0, 2 or 3.

## MCP server

`kvant mcp` speaks the Model Context Protocol over standard input and output.

```
kvant mcp --scope scope.yaml
kvant mcp --allow example.com --allow ./repo
```

| Tool | Does |
| --- | --- |
| `scan_endpoint` | Checks one TLS, STARTTLS or SSH endpoint. |
| `map_domain` | Finds a domain's hosts, then checks each. |
| `scan_code` | Checks a folder for cryptography in code, configuration, keys and dependencies. |
| `compare` | Compares two recorded scans. |
| `get_cbom` | Returns the CycloneDX 1.6 CBOM of a recorded scan. |

An assistant chooses what to call, so the server limits what can be touched. The scanning tools work only inside
the scope the server was started with. A target outside it is refused and the refusal is the tool's answer. With no
scope, nothing is scanned. The scope's rate limits apply.
