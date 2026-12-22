# Changelog

## Unreleased

- `kvant code PATH` checks a folder or a git repository. It was listed in the menu but was not a command, so the word `code` was scanned as a host name.
- cryptography 48 or later is required. Earlier versions have no usable ML-KEM, which the completed X25519MLKEM768 handshake needs.

## v0.1.0

First release.

- Network probing with standard handshakes only: TLS on any port (STARTTLS for mail, directory, database and chat protocols), SSH and IKEv2. Completed TLS 1.3 handshakes with real X25519MLKEM768 key shares. Key exchange and authentication are each reported as supported, negotiated, preferred and fallback.
- The same terms in every output. Key exchange: PQ REQUIRED, PQ NEGOTIATED, PQ SUPPORTED NOT USED, CLASSICAL ONLY, NOT DETERMINED. Authentication: PQ, MIXED, CLASSICAL. Severity: HIGH, MEDIUM, LOW, INFO. A service takes the worst verdict among its addresses. A completed classical handshake is CLASSICAL ONLY unless a PQ group was accepted on request. NOT DETERMINED is printed only when no handshake completed; a probe that gave no answer is never read as "not supported".
- Discovery: `kvant map` finds subdomains from certificate transparency and DNS, then checks each. Targets also come from a file, nmap or masscan XML, or a URL scheme that names the protocol.
- Code, configuration, keys, dependencies, binaries, container images and cloud key services are scanned from a path or an inventory.
- Evidence on every finding, and an evidence block under each service whose lines each name the probe that recorded them. Each finding has a stable ID; `kvant explain ID` says what it means, why it matters and which standards requirements apply. No fix text.
- Scoring from 0 to 750 from the standards requirements met: each requirement weighs its action times its date, a standard score is the weighted share met, and the asset score is the mean of its standard scores. Five subscores, a score for each standard, a letter grade from A to F and a harvest-now-decrypt-later level. Every weight, band, grade and severity is in `data/scoring.yaml`.
- A summary of at most four sentences after each scan, from a template or a configured model, each sentence checked against the result before display.
- Standards and dated requirements: NIST IR 8547, SP 800-131A, SP 800-52, FIPS 140-3, CNSA 2.0, ASD ISM, UK NCSC, the EU roadmap, PCI DSS, ISO 27001 and SOC 2.
- Terminal interface with a menu and live progress. Framed sections in one order: Scan, Services, Domain, Code, Not probed, Clients, Readiness, Deadlines, Findings, Summary. Web console on this machine, with four status colours that each have one meaning and a key in the footer: Overview, Risks, Assets, Exposure map, Code, Deadlines, History with comparison, New scan. The HTML report uses the terminal's sections. Terminal and report words come from `data/strings.yaml`, theme tokens from `data/theme.yaml`.
- Outputs: JSON, JSONL, CSV, SARIF, CycloneDX 1.6 CBOM (JSON and XML), an HTML report, an SVG badge and encrypted bundles.
- Automation: `--require` and `--fail-below` gates with exit codes 0, 2 and 3, `--baseline`, `kvant ci` with a job summary, a GitHub Action, a pre-commit hook, continuous mode with webhooks, and an MCP server.
- Authorised use: scope files are enforced and rate limits are on by default (`data/discovery.yaml`).
- Nothing is hard-coded: algorithms, group IDs, probes, client profiles, standards, scoring, strings and theme tokens live in versioned data files with sources, refreshed by `kvant update`.
- Validation lab with one profile for each key exchange status. Start-up timings are in `docs/performance.md`.
