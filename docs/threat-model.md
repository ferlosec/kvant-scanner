# Threat model

## Assets

- Results: inventories of broken cryptography are a map for an attacker.
- Credentials KVANT may use: registry tokens, AWS credentials, GitHub token, AI endpoint key, webhook secret.
- The machine running KVANT.
- Targets: KVANT must not harm or overload them.

## Adversaries and mitigations

| Threat | Mitigation |
|---|---|
| A hostile server sends malformed or oversized TLS, SSH or IKE data | Own parsers with bounds checks; record and handshake caps; AEAD-checked decryption of the server handshake; SSH banner and packet length limits; strict timeouts on every read; parse errors end the probe, never the scan |
| A hostile repository or image (path traversal, symlinks, huge files, zip bombs) | Files are read, never executed or imported. Symlinks leaving the tree are skipped. Archives: member names normalised, absolute and `..` paths dropped, links and devices skipped, per-member and total size caps, member count cap. Git clones run with hooks disabled, `protocol.file.allow=never`, `core.symlinks=false`, no prompts, a depth limit and a timeout |
| Hostile XML (pom.xml, SBOMs) | defusedxml for parsing |
| Hostile YAML in scope or data files | `yaml.safe_load` only; data files validated before use |
| Formula injection through CSV exports | Values starting with `=`, `+`, `-`, `@`, tab or CR are prefixed with `'` |
| Secrets in scanned code reaching reports | Evidence lines mask string literals of 32 or more characters unless they match public identifier patterns; private key blocks are removed; key files record type and size only |
| Results read by other local users | Results, reports, CBOMs, history database and bundles are written 0600 on POSIX; output directories 0700. `--encrypt` seals outputs with AES-256-GCM, key from scrypt (n=2^16, r=8, p=1) |
| Credential exposure | Credentials only from environment variables or an owner-only config file; KVANT refuses a config file readable by others; credentials are never logged, written to results or sent anywhere but their own service |
| Scanning outside authorisation | Scope enforcement before every connection, including names from discovery and resolved addresses; refusals recorded. Passive handshakes only. Rate limits and concurrency caps on by default |
| Web console abuse | Binds to 127.0.0.1 by default; any other address requires an access token. Strict CSP (`default-src 'none'`, scripts and styles from the console's own files only, nothing inline), CSRF token on every form, Origin check on POST, HttpOnly SameSite=Strict cookies, escaped output, `X-Frame-Options: DENY`, `no-store`. Serve behind TLS when exposed |
| Webhook leakage | HTTPS only; payload carries titles, verdicts and locations, not evidence data; optional HMAC-SHA256 signature |
| AI data leakage | Off by default. Sensitive mode (default when enabled) refuses non-local endpoints; with a remote endpoint allowed, only file paths are sent, never contents. AI output only suggests files; it never creates a finding |
| Supply chain | Dependencies pinned with hashes; pip-audit, bandit and CodeQL in CI; Dependabot; actions pinned by commit; releases built in CI, with build provenance attestations once the repository is public; SBOM and CBOM attached to each release |

## Out of scope

Defending against a compromised local machine or a malicious data file source (`kvant update` trusts this repository's main branch over HTTPS and validates structure, not intent).
