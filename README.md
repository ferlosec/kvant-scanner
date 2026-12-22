# KVANT Scanner

![KVANT: post-quantum cryptography scanner for TLS, SSH, QUIC and IKEv2](docs/images/kvant.png)

Finds cryptography a quantum computer will break, in live services, certificates, code and key stores, and
scores every asset against 11 standards with dated requirements. Open source.

It connects to a service the way a current browser or SSH client does and records which key exchange and
signature algorithms the server selects. It reads certificates, source code, configuration, keys and dependency
files for the same algorithms. Each finding is mapped to the requirements of the published standards
(NIST IR 8547, CNSA 2.0, ASD ISM and eight more) and the result is scored from 0 to 750.

Findings are based on:

1. **Handshake probes.** TLS, SSH, QUIC and IKEv2. Key exchange and authentication, each reported as supported,
   negotiated, preferred and fallback.
2. **Certificates.** Key type, key size and signature algorithm of every certificate in the chain.
3. **Code and files.** Algorithm use in source code, server and VPN configuration, keys on disk, lock
   files, SBOMs, binaries and container images.
4. **Standards data.** Requirements and dates from eleven standards, kept as YAML with a source for every entry.

Notes:

- A server that accepts X25519MLKEM768 but selects x25519 for a current client is reported as
  PQ SUPPORTED, NOT USED. The verdict follows what was negotiated.
- Every finding carries its evidence: the handshake fields, the certificate field, or the file and line.
- A probe that fails or is ambiguous is reported as NOT DETERMINED.
- No remediation text. The tool reports findings and the requirements that apply to them.

![kvant output for the lab in a terminal](docs/images/terminal.png)

## Install

```
pipx install kvant-scanner
```

Python 3.10 or later on Linux, macOS and Windows. The command is `kvant`. Cloud inventory for AWS needs the
extra: `pipx install 'kvant-scanner[aws]'`.

## The menu

Run `kvant` with no arguments.

```
   __ ___   _____   _  ________
  / //_/ | / / _ | / |/ /_  __/
 / ,<  | |/ / __ |/    / / /      Post-Quantum Cryptography Scanner
/_/|_| |___/_/ |_/_/|_/ /_/       Benjamin Ferlauto, v0.1.0

  [1] Check a website   every TLS and SSH service on one host or URL
  [2] Map a domain      subdomains from certificate transparency and DNS, each one checked
  [3] Check code        a folder or a git repository
  [4] Recent results    open, export or compare past scans

  [u] Update    [w] Web console    [h] Help    [q] Quit

kvant>
```

Each menu entry is also a command.

## Usage

Scan a host. A URL scheme selects the protocol and port.

```
kvant example.com
kvant smtp://mail.example.com ssh://bastion.example.com:2222
```

Enumerate the subdomains of a domain, scan each one, and exit non-zero unless every service negotiates
post-quantum key exchange.

```
kvant map example.com --require pq-negotiated -f json,html,cbom
```

Check a folder or a git repository.

```
kvant code ./repo
```

Scan a repository in CI and compare with the main branch.

```
kvant ci . --require no-high --fail-below 400 --baseline origin/main
```

Exit codes: 0 pass, 2 fail, 3 not determined. See [docs/integration.md](docs/integration.md).

## Output

The terminal and the HTML report print the same sections in the same order: Scan, Services, Domain, Code,
Not probed, Clients, Readiness, Deadlines, Findings, Summary. Examples:
[docs/output-examples.md](docs/output-examples.md).

- **Evidence.** Under each service: negotiated, preferred, each PQ group tried, HRR, TLS 1.2, TLS 1.0/1.1,
  static RSA, fallback, certificate, ML-DSA, and each address with its own verdict. Each line is a recorded
  probe; the JSON holds the probe ID (`details.evidence`). `--brief` hides the block.
- **Not probed.** What was left out and the option that enables it, such as `--third-party` for provider hosts
  found through CNAME and MX records.
- **Findings.** What the probe saw and the requirement it falls under. `kvant explain <ID>` prints the long
  form and the standards requirements that apply.
- **Summary.** At most four sentences: verdict and score, the services that give current clients classical key
  exchange, authentication, and the nearest deadline. Written from the result by a template.

The summary can be written by a language model instead (`--ai-model`; a local Ollama endpoint by default, an
OpenAI-compatible or Anthropic endpoint with `--ai-endpoint`; the Anthropic one needs
`pipx install 'kvant-scanner[anthropic]'`). Each sentence is checked against the result, and a sentence with
a number or a name that is not in the result is dropped.

## Web console

`kvant web`, or `w` in the menu. It opens on 127.0.0.1. If an earlier console is still running it opens that one.

![Web console overview](docs/images/web-overview.png)

The overview shows the score and grade, checks passed by category, a subscore for each dimension,
harvest-now-decrypt-later exposure, requirements met for each standard, requirements not met, key exchange
status, algorithms in use, the lowest scoring assets, deadlines and the score over saved scans. The score change
and the trend compare scans of the same targets only.

Colours, with the key in the footer of every page:

| Colour | Used for |
|---|---|
| green | PQ, check passed, requirement met, grades A and B |
| amber | classical, MEDIUM, grades C and D |
| red | broken, HIGH, date passed, grade F |
| grey | not determined, LOW, INFO |

| Page | |
|---|---|
| Risks: grade, checks by category, each check with what was found | ![Risks](docs/images/web-risks.png) |
| Assets: every asset with verdict, score, key exchange, certificate and backends | ![Assets](docs/images/web-assets.png) |
| Asset: handshake path, clients, backends, certificate chain, requirements, evidence | ![Asset](docs/images/web-asset.png) |
| Finding: what an ID means and the standards requirements that apply | ![Finding](docs/images/web-finding.png) |
| Exposure map: assets joined by issuing CA and shared key | ![Exposure map](docs/images/web-map.png) |
| Code: findings in code and files, with the line and how the value was traced | ![Code](docs/images/web-code.png) |
| Deadlines: requirement dates on one timeline, then every requirement | ![Deadlines](docs/images/web-deadlines.png) |
| History: score over time for the same targets, and comparison of two scans | ![History](docs/images/web-history.png) |
| New scan: targets, mode and what a scan sends | ![New scan](docs/images/web-scan.png) |

- **Search** (`Ctrl K` or `/`): assets, finding IDs and pages.
- **New scan**: the same pipeline, scope rules and rate limits as the command line. Available only when the
  console is bound to this machine.
- **Export**: HTML report, JSON, CycloneDX CBOM, SARIF, CSV or a badge.

Pages work without JavaScript. The console answers only requests addressed to this machine, sends a strict
Content-Security-Policy and checks a token on every form.

## Verdicts

The same terms are used in the terminal, the reports, the console and the JSON.

| Key exchange | Means | Colour |
|---|---|---|
| PQ REQUIRED | Post-quantum negotiated, and a client offering only classical key exchange is refused. | green |
| PQ NEGOTIATED | Post-quantum negotiated by current clients. Fallback is reported separately. | green |
| PQ SUPPORTED, NOT USED | A post-quantum group is accepted when asked for, but current clients get classical. | yellow |
| CLASSICAL ONLY | Classical negotiated and every tested post-quantum group refused. | red |
| NOT DETERMINED | A probe failed or was ambiguous. | grey |

A service takes the worst verdict among its addresses, and each address is listed with its own.

| Authentication | Means | Colour |
|---|---|---|
| PQ | Post-quantum signatures and certificates only. | none |
| MIXED | Post-quantum offered beside classical. | yellow |
| CLASSICAL | RSA, ECDSA or EdDSA. | yellow |

| Severity | Means | Colour |
|---|---|---|
| HIGH | A broken algorithm or protocol that current clients get: MD5, SHA-1 signatures, 3DES, RC4, RSA-1024, TLS 1.0. | red |
| MEDIUM | The same reachable by old clients only, or classical public-key cryptography that current clients get. | yellow |
| LOW | Classical public-key cryptography reachable by old clients only. | grey |
| INFO | Recorded, not counted. | grey |

Findings in tests, examples, vendored code or non-security uses are INFO. Each finding has a stable ID. The JSON
also holds the internal class of each algorithm (`classification.verdict`).

## Score

0 to 750 for each asset, each domain and overall, with a grade.

| Band | Grade | Score |
|---|---|---|
| Ready | A | 675 to 750 |
| On track | B | 525 to 674 |
| At risk | C, D | 300 to 524 |
| Not ready | F | below 300 |

How it is calculated:

- A requirement applies to an asset when the asset has a finding in a dimension the requirement governs. It is
  met when no finding falls under it.
- Requirement weight = action (disallowed 1.0, deprecated 0.75, review 0.5) x date (passed 1.0, falling to 0.25
  ten years ahead, 0.25 with no date).
- An algorithm offered only to legacy clients costs 0.3 of a requirement, not all of it.
- Standard score = 750 x the weighted share of its requirements met.
- Asset score = the mean of its standard scores. Each standard counts the same.

Output shows the count behind the score, for example "537 of 750, grade B, 7 of 26 requirements met, 17 in
part", with a subscore for each dimension and a score for each standard.

Harvest-now-decrypt-later exposure is rated none, low, medium, high or critical from the exposure of the asset,
whether the channel carries data and how long that data stays sensitive.

Weights, bands and grades are in `src/kvant/data/scoring.yaml`. See [docs/scoring.md](docs/scoring.md).

## Authorised use

Scan only what you own or are authorised to test.

- Scope is enforced. A scope file lists the allowed domains, CIDRs, paths, repositories, images and cloud
  accounts. Anything outside it is refused and listed as refused. Without a scope file the scope is exactly the
  targets you name.
- Probes are standard handshakes: TLS, SSH, QUIC and IKEv2 hellos, one standard greeting on plaintext broker and
  database ports, and on HTTPS one `GET /`. No exploitation, no fuzzing, no credentials used against targets.
- Rate limits are on by default: 50 new connections per second to one address and 4 open at a time to one
  endpoint (`limits` in `data/discovery.yaml`; a scope file, `--rate` and `--per-target` change them). Full
  enumeration (`--full`) and certificate transparency discovery are off until you ask for them.
- Scanned code is never executed. Key material is never printed or stored.

## What it inspects

- **Network.** TLS on any port; STARTTLS for SMTP, IMAP, POP3, LDAP, FTP, XMPP, PostgreSQL and MySQL; implicit
  TLS; SSH; QUIC; IKEv2 (best effort). Key exchange and authentication as supported, negotiated, preferred and
  fallback. HelloRetryRequest, TLS 1.2 downgrade, legacy TLS, static RSA, split-ClientHello tolerance, ECH. Client
  simulation for current browsers and libraries. Every IPv4 and IPv6 address behind a name, with inconsistency
  between them and CDN edge marking. The whole certificate chain, including ML-DSA, SLH-DSA and composite keys,
  public or private PKI (`--ca-file`, `--insecure`); the chain is kept and audited when it does not validate.
- **Inputs.** Hosts, URLs, a targets file (`-T`), CIDRs in scope, nmap and masscan XML.
- **Services.** Mail, message brokers, databases, DNSSEC, JWT and OIDC signing keys, SAML metadata.
- **Code.** Python, JavaScript and TypeScript, Java, Kotlin, Go, C#, C and C++, Rust, PHP and Ruby, with file and
  line, tracing of constants across files, test and vendored code marked, security use told from non-security use.
- **Files.** Server and VPN configuration, infrastructure as code, keys and certificates on disk, dependency lock
  files, SBOMs, binaries, container images.
- **Cloud key management** (read-only, opt-in per target): AWS, Azure Key Vault, Google Cloud KMS, HashiCorp Vault,
  Kubernetes.

Limits of each area: [docs/coverage.md](docs/coverage.md).

## Standards

Algorithms, group IDs, client profiles, standards, deadlines, scoring weights and probe definitions are YAML
files under `src/kvant/data/`, not code. Every entry names a source with a URL and retrieval date.
`kvant update` refreshes them. `--standards IDS` limits a scan to the standards you name.

| Standard | Version in the data |
|---|---|
| NIST IR 8547 | final, 27 October 2026 |
| NIST SP 800-131A | Rev. 2 |
| NIST SP 800-52 | Rev. 2 |
| FIPS 140-3 | with SP 800-131A Rev. 2 transitions |
| NSA CNSA 2.0 | CSA May 2025 and FAQ |
| Australian ISM | December 2026 |
| UK NCSC PQC migration timelines | March 2025 |
| EU PQC roadmap | June 2025 |
| PCI DSS | v4.0.1, June 2024 |
| ISO/IEC 27001 | 2022 |
| SOC 2 | Trust Services Criteria 2017, points of focus revised 2022 |

Deadline rows show the date, the days left or "passed", and the assets affected. See
[docs/standards.md](docs/standards.md) and [docs/data-sources.md](docs/data-sources.md).

## Output and integration

JSON, JSONL, CSV, SARIF 2.1.0, CycloneDX 1.6 CBOM (JSON and XML), a single-file HTML report and an SVG
readiness badge. Baseline diff (improved, regressed, new, removed). A GitHub Action that writes SARIF
and a job summary. An MCP server, `kvant mcp`, with the tools `scan_endpoint`, `map_domain`, `scan_code`,
`compare` and `get_cbom`, which scans only inside the scope it was started with.
Details: [docs/integration.md](docs/integration.md).

For scripts, `-qq` prints nothing but errors and writes the result with `-f`; `-T FILE` reads targets from a
file. `KVANT_TIMING=1` prints how long each phase of a run took.

## Performance

Measured on a GitHub-hosted runner ([docs/performance.md](docs/performance.md)): `kvant --version` takes
12.2 ms. A single scan opens its first connection 116.6 ms after the process starts. The target is 80 ms.

## Validation

A docker compose lab runs servers with known configurations from one pinned image: classical only, PQ
preferred, PQ required, PQ supported but not preferred, a post-quantum group reached only through a HelloRetryRequest,
pure ML-KEM, legacy TLS, a private CA, mixed backends behind one name, SSH with and without post-quantum key
exchange, and STARTTLS mail. `kvant lab verify` scans each one and compares the verdict with the expected one. CI runs it on
main and before every release. See [docs/lab.md](docs/lab.md).

## Security

Threat model: [docs/threat-model.md](docs/threat-model.md). Reporting: [SECURITY.md](SECURITY.md). Results are
written owner-only; `--encrypt` seals them into an AES-256-GCM bundle. Credentials come from environment variables
or an owner-only config file and are never logged or reported. The web console listens on 127.0.0.1.

## Licence

MIT. Benjamin Ferlauto.
