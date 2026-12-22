# Scoring

All numbers here come from `src/kvant/data/scoring.yaml` and `src/kvant/data/risk.yaml`. Change a local copy (`kvant data path` shows where) to change them. Reports show the values used, and every score carries its calculation (`calculation` in the JSON).

## Scale

0 to 750 for each asset, each domain and overall. The score is built from the requirements of the loaded standards (`src/kvant/data/standards/*.yaml`).

## Requirements

A requirement applies to an asset when the asset has a counted finding in a dimension the requirement governs, and the asset type and exposure fit the requirement. It is met when no counted finding of the asset falls under it. A finding without a class (not determined) neither applies a requirement nor fails one. A rule on the parameters of one algorithm family (ISM on ML-KEM-768, ML-DSA-65, ML-KEM-512 and ML-DSA-44) applies only to an asset that uses that family, so an asset without ML-KEM neither meets nor fails it.

A requirement that governs several dimensions is met in part when only some of them fail. Each governed dimension counts by its weight: key exchange 3, authentication 2, certificate chain 1, symmetric 1, protocol 1.

Every finding sits in one of two tiers.

- Negotiated: what current clients get. The completed browser-class handshake, the certificate served, the SSH algorithms a current OpenSSH client ends up with, code and configuration in use. A dimension failed here loses its whole share.
- Offered: reachable by legacy clients only. TLS 1.0 next to TLS 1.3, a CBC suite no current client picks, RSA key transport, classical fallback next to a PQ group. A dimension failed only here loses 0.3 of its share.

When the addresses behind one name disagree and some negotiate a classical group, that group is a key exchange finding in the negotiated tier: clients reach any address, so the service is scored on it.

A transport setting that is not an algorithm or a protocol version (HSTS) is a finding with a severity, and it fails a requirement only when the requirement names it.

## Requirement weight

```
weight = action weight x date weight
```

| Action in the standard | Weight |
|---|---|
| disallowed, not-approved, required | 1.0 |
| deprecated, migrate | 0.75 |
| review | 0.5 |

| Date of the requirement, read on the day of the scan | Weight |
|---|---|
| passed | 1.0 |
| ahead | 1.0 on the day, falling in a straight line to 0.25 ten years ahead |
| none set by the standard | 0.25 |

## Standard score, asset score

```
standard score = 750 x sum(weight x share met) / sum(weight)     over the requirements of one standard
asset score    = mean of its standard scores
```

Every standard counts the same, however many requirements it has. An asset to which no requirement applies is not scored.

The JSON holds every requirement that applied, with its weight, how the weight was worked out and the share met (`score.requirements` on each asset, `summary.overall.requirements` for the scan), and each standard with its score and the count met (`score.standards`).

## Subscores

Key exchange, authentication, certificate chain, symmetric and protocol. A subscore is `750 x sum(weight x share met) / sum(weight)` over the requirements that govern the dimension, across all standards, counting only the findings of that dimension. Outputs print the requirements met beside it.

Every output gives two counts next to a score: the requirements met in full, and those met in part (a share above 0 and below 1, from a legacy offer or from one governed dimension failing while another holds). The score counts the share; the first count does not, which is why an endpoint with more legacy offers can show fewer requirements met and a higher score than a classical one. For a scan with several assets a requirement is met when every asset meets it, and in part when some do.

## Domain and overall

Assets are grouped by domain (the scanned name they sit under, otherwise the last two labels of the host name), by system (from the scope file) and overall. A group score is the exposure-weighted mean of its asset scores: internet-facing 3, unknown 2, internal 1. A requirement counts as met for a group when every asset it applies to meets it.

## Bands, grade and severity

| Band | Grade | Score |
|---|---|---|
| Ready | A | 675 to 750 |
| On track | B | 525 to 674 |
| At risk | C | 400 to 524 |
| At risk | D | 300 to 399 |
| Not ready | F | 0 to 299 |

The cut-offs are set against reference endpoints:

| Endpoint | Score | Band |
|---|---|---|
| ML-KEM-1024, ML-DSA-87, TLS 1.3, AES-256 | 750 | Ready |
| X25519MLKEM768 negotiated, RSA-2048 certificate | 614 | On track |
| the same with classical fallback accepted | 557 | On track |
| x25519, RSA-2048 certificate, TLS 1.3 | 428 | At risk |
| TLS 1.0, 3DES and RSA-1024 given to current clients | 261 | Not ready |

These are the scores on 2026-12-22. Dated requirements weigh more as their dates approach, so the score of an endpoint that still fails them falls over time. A test (`test_the_scale_runs_from_nothing_met_to_everything_met`) holds the order and the bands. Severity comes from `severities` in `scoring.yaml`, by the internal class of the algorithm and who gets it:

| Severity | Class | Who gets it |
|---|---|---|
| HIGH | broken today | current clients |
| MEDIUM | broken today | old clients only |
| MEDIUM | classical public-key | current clients |
| LOW | classical public-key | old clients only |
| INFO | anything not counted, or not determined | |

Findings say what was seen and why it matters. No output carries fix text.

## Verdicts and findings

A service takes the key exchange verdict its handshakes show. A completed classical handshake is CLASSICAL ONLY unless a PQ group was accepted on request (PQ SUPPORTED, NOT USED), also when some PQ probes gave no answer; the evidence block lists those probes with `?`. NOT DETERMINED is printed only when no handshake completed.

## Saved scans

Scans saved under an earlier scale are scored again from their own findings when they are read, and the history column is rewritten once, so trends stay on one scale.

## Harvest now, decrypt later

Only classical or broken key exchange counts.

```
score = exposure x data-carrying x shelf life x tier
```

- Exposure: internet 1.0, unknown 0.75, internal 0.5.
- Data-carrying: 1 when the channel carries data, 0.5 when unknown, 0 when not.
- Shelf life, from the system's data class in the scope file: ten years or more 1.0, two to ten years 0.8 (the default when no class is set), under two years 0.5, public data 0.
- Tier: 1.0 when current clients get that key exchange, 0.3 when only legacy clients do.

Levels: CRITICAL 0.9+, HIGH 0.6+, MEDIUM 0.3+, LOW above 0, NONE at 0 or when no such key exchange was observed. The overall level is the highest among the assets.

## Time to risk

Mosca's inequality: shelf life x (from the system's data class, set in the scope file) plus migration time y (from the hardest change the asset needs) against z, the years until a cryptographically relevant quantum computer (earliest 2030, likely 2035, latest 2040 by default). Status: exposed (x + y exceeds the latest estimate), exposed-likely, at-risk (exceeds the earliest), within-window.

## Standards and deadlines

`--compliance IDS` (or `--standards`) limits the mappings to the standards named. `kvant data standards` lists them: NIST IR 8547, NIST SP 800-131A, NIST SP 800-52, CNSA 2.0, FIPS 140-3, ASD ISM, UK NCSC, EU PQC roadmap, PCI DSS, ISO 27001 and SOC 2. Each requirement that has findings gives one deadline row with its date, the days left or "passed", and the assets affected. ISO 27001 and SOC 2 set no post-quantum date; their rows say "no date".

`kvant explain ID` prints what a finding ID means, why it matters, and the standards requirements that apply.
