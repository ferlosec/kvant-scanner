# Method

## Pipeline

1. Targets are classified (domain, host:port, URL, CIDR, path, git URL, image, cloud account, list file).
2. Scope check. With `--scope`, every target, every name found by discovery and every resolved address must be inside the scope file; anything else is refused and recorded. Without a scope file the scope is exactly the named targets.
3. Discovery (network targets): DNS A, AAAA, CNAME, MX, TXT, HTTPS/SVCB and CAA. With `discover: true`, DNS SRV records and certificate transparency (crt.sh) add in-scope names. CNAME and MX targets that match `data/providers.yaml` become third-party assets.
4. Probes on open ports (`data/ports.yaml`; ports outside that list get one connection that waits briefly for an SSH banner, otherwise they are treated as TLS). Every resolved IPv4 and IPv6 address is probed (see Backends).
   - TLS: targeted probes from `data/probes.yaml`, run in three stages. A probe whose answer an earlier one already gave is skipped and its answer recorded as derived, naming the probe it came from.
     1. `modern`: the browser-class offer (X25519MLKEM768 and X25519 key shares). The handshake is completed: KVANT derives the handshake keys from the real shared secret, decrypts the server's Certificate, CertificateVerify and Finished, verifies Finished and the CertificateVerify signature, and sends its own Finished. The ClientHello goes out in two TCP segments, which tests whether the path accepts a split hybrid ClientHello. On HTTPS services one `GET /` on the same connection reads HSTS, Server and Alt-Svc (headers only).
     2. In parallel: `classical-13` (classical groups only), `pq-sweep` (post-quantum groups with no key share: the server names one in a HelloRetryRequest, KVANT completes the handshake with it on the same connection, then repeats without that group until the server refuses), `tls12`, `legacy` (TLS 1.1 and older) and `mldsa` (ML-DSA signature schemes only).
     3. `preference` (classical group listed first, both shares), `hrr-upgrade` (post-quantum group listed, classical share only) and `rsa-kex` (static RSA key transport, often derived from the certificate key or an earlier cipher).
     If the split ClientHello gets no answer, `modern-unsplit` and `small-classical` tell a path problem from a dead endpoint.
   - Key exchange and authentication are reported as supported (each post-quantum group on its own), negotiated (completed handshake), preferred (server's choice against the client's order) and fallback (whether a classical-only client connects). Status: `pq-enforced`, `pq-with-fallback`, `pq-negotiated`, `pq-available-not-negotiated`, `classical-only`, `classical-negotiated` (some post-quantum groups inconclusive) or `inconclusive`.
   - Evidence strength, strongest first: completed handshake, server key share, HelloRetryRequest. A timeout, reset, silent close or malformed answer is inconclusive, never "not supported". Only an alert or the server choosing something else is a negative answer.
   - Client simulation: what each profile in `data/clients.yaml` (Chrome, Edge, Firefox, Safari, OpenSSL, Go, Java, .NET on Windows, a TLS 1.2-only client) negotiates, worked out from the probe answers and labelled derived. With `--full` each distinct profile offer is also sent and the result labelled observed.
   - Certificates come from the decrypted TLS 1.3 Certificate message (TLS 1.2 or older when TLS 1.3 is not offered). The chain is validated against the Mozilla roots in certifi and, with `--ca-file`, a private CA file. A failed validation keeps the chain, audits every certificate and records the error; `--insecure` makes that finding informational.
   - `--full` adds every classical group on its own, TLS 1.0 and SSL 3.0 on their own, cipher suite enumeration by remove-and-retry, and the observed client handshakes.
   - QUIC: when Alt-Svc or a DNS HTTPS record advertises h3, one QUIC version 1 Initial (RFC 9001 keys) carries the browser-class ClientHello; the group is read from the server's ServerHello and the connection is closed.
   - ECH: the `ech` parameter of DNS HTTPS records is parsed and the HPKE KEM classified.
   - Backends: the `modern` probe runs on every other in-scope address; where the answer (group, version or leaf certificate) differs, the full probe set runs there too. A CDN edge is marked when a CNAME or a response header in `data/providers.yaml` says so; otherwise the field is empty, not "origin".
   - STARTTLS: SMTP, IMAP, POP3, FTP, LDAP, XMPP (client and server), PostgreSQL and MySQL preambles before each handshake.
   - SSH: one connection. The banner and server KEXINIT give offered, preferred and fallback algorithms; client profiles in `data/clients.yaml` give the negotiated result. KVANT then runs mlkem768x25519-sha256 (RFC 10042), or curve25519-sha256 when that is all the server offers, to the server's reply and verifies the host key signature over the exchange hash (Ed25519, ECDSA, RSA). It disconnects before NEWKEYS.
   - Plaintext services (`proto: plain` in `ports.yaml`): one standard greeting per port (Redis PING, Kafka ApiVersions, the AMQP header, MongoDB hello, SQL Server PRELOGIN with encryption off). An answer means the port serves plaintext; SQL Server's ENCRYPTION option says required, off (login only) or not supported. PostgreSQL and MySQL TLS refusal comes from SSLRequest and the greeting's capability flags.
   - DNSSEC: DNSKEY records of domain targets, classified by algorithm (`registry/dnssec_algorithms.yaml`).
   - Identity: on HTTPS port 443, one GET for `/.well-known/openid-configuration`; a jwks_uri on an in-scope host is read too. An https URL target with a path is read as JWKS, OIDC discovery or SAML metadata. Redirects are not followed; documents are capped at 1 MB.
   - IKEv2: IKE_SA_INIT with modern proposals and RFC 9370 ML-KEM additional key exchanges, INVALID_KE_PAYLOAD and cookie handling, and one legacy proposal to test acceptance. Best effort: a responder that stays silent proves nothing.
   Private key shares are generated per probe and discarded after it. No application data is sent apart from the one `GET /` on HTTPS services.
5. Cloud key inventories (opt-in per target, read-only list and get calls): AWS, Azure Key Vault, Google Cloud KMS, Vault transit, Kubernetes TLS secrets (tls.crt only) and cert-manager Certificates. Key types map to classifier names in `data/kms.yaml`.
6. Files (paths, cloned repositories, image filesystems): code, configuration, keys and certificates, dependency manifests, binaries.
7. Classification, context, risk, standards, scores, and a catalogue ID with why it matters for every finding.

## Classification

`data/tokens.yaml` splits a name (a TLS group, an SSH algorithm, a cipher suite, a call argument) into algorithm components with parameters (size, curve, mode, hash). `data/algorithms.yaml` gives each algorithm a default verdict and rules on parameters (RSA below 2048 bits is weak, AES in ECB mode is weak, and so on). Components are combined for a role (key exchange, signature, cipher, hash, MAC, KDF, protocol): a post-quantum and a Shor-vulnerable component together are hybrid; a signature over a broken hash is weak. Every classification records the rule and sources that decided it.

## Code

Python is parsed with the standard `ast` module: imports and aliases are resolved, module constants are followed across files, function defaults and one level of call sites are traced (a key size passed as an argument from another module resolves to its value). Other languages use per-language rules in `data/rules/*.yaml` with resolution of named constants defined anywhere in the tree. Each hit records the trace it followed.

Context grading (`data/context.yaml`): paths decide the environment (test, example, vendored); surrounding words and flags decide the use (security or not, for example `usedforsecurity=False` or a checksum). Hashes in non-security use and anything in tests, examples or vendored code become informational. The finding lists the reasons.

## Limits

- Binary and container analysis is best effort: stripped, static or packed binaries can hide libraries, versions and constants; a constant shows an algorithm is compiled in, not that it is called.
- IKEv2 is best effort.
- QUIC is probed to the server's first Initial packets only; the QUIC handshake is not completed, so the group is server-share evidence.
- Without `--full`, cipher suites are those the probes negotiated, not every suite the server accepts.
- Client simulation is derived unless `--full`: it assumes the server's choice follows the order seen in the probes.
- A CDN edge is marked only from CNAME or response headers; an empty field does not mean origin.
- SSH fallback is read from the server's KEXINIT (advertised), not from a second handshake.
- Chain validation uses the cryptography library; keys it cannot verify (ML-DSA chains on some versions, composites) give an error that names the reason.
- Code tracing follows one level of call sites in Python and named constants in other languages; values computed at run time are reported as unknown with the reason.
