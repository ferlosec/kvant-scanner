# Standards mappings

Each file in `src/kvant/data/standards/` defines standards and requirements. A requirement applies to a finding when all its conditions hold:

| Field | Condition |
|---|---|
| `dimensions` | finding's scoring dimension |
| `verdicts` | finding's verdict |
| `components_any` | regex that must match the algorithm, input name or title |
| `components_none` | regex that exempts the finding |
| `applies_when` | regex: the requirement is scored only for an asset with a finding that matches. For rules on the parameters of one algorithm family, such as ML-KEM-768 |
| `asset_types` | asset type (tls-endpoint, ssh-endpoint, repository, ...) |
| `exposure` | internet, internal, unknown |

Each requirement has an `action` (deprecated, disallowed, not-approved, required, migrate), a `date` and sources. The deadline view groups findings by requirement and date, with the affected assets.

| File | Standard | Requirements |
|---|---|---|
| nist.yaml | NIST IR 8547 (final, 27 October 2026), SP 800-131A Rev. 2, SP 800-52 Rev. 2 | Classical public-key key establishment and signatures deprecated after 2030 and disallowed after 2035; below-112-bit and SHA-1 signatures disallowed; 3DES; TLS versions |
| cnsa.yaml | NSA CNSA 2.0 | ML-KEM-1024 and ML-DSA-87 exclusive by 2033 for web and cloud, 2030 for networking equipment, 2033 for software; AES-256 and SHA-384/512 |
| fips.yaml | FIPS 140-3 | Broken algorithms cannot be approved; ML-KEM, ML-DSA, SLH-DSA approved (informational) |
| ism.yaml | ASD ISM December 2026 | DH, ECDH, ECDSA and RSA not approved beyond 2030 (ISM-0472, 0474, 0475, 0476); ML-KEM-768 and ML-DSA-65 not beyond 2030; ML-KEM-512 and ML-DSA-44 not approved; AES-128/192 and SHA-224/256 not beyond 2030 |
| ncsc.yaml | UK NCSC | Priority migration by 2031, all by 2035 |
| eu.yaml | EU coordinated roadmap | High-risk use cases by end 2030, the rest by 2035 |

Limit the mapping with `--standards asd-ism,nist-ir-8547`. Add a standard by adding a file; `kvant data check` validates sources.
