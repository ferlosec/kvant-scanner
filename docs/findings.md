# Findings

Every finding carries one of these stable IDs. `kvant explain ID` prints the same text.

## KVANT-TLS-KX-CLASSICAL

**Classical key exchange only**

What it means: Every key exchange the endpoint completed was classical (ECDHE, DHE or RSA). No post-quantum group was accepted.

Why it matters: Sessions recorded today can be decrypted once a cryptographically relevant quantum computer exists (harvest now, decrypt later). Shor's algorithm breaks ECDH, DH and RSA.

## KVANT-TLS-KX-PQ-NOT-NEGOTIATED

**Post-quantum key exchange available but not negotiated**

What it means: The endpoint accepts a post-quantum group when it is offered on its own, but a modern client offering X25519MLKEM768 with classical groups gets classical key exchange or is refused.

Why it matters: Browsers and libraries that offer PQ groups still receive classical key exchange, so their sessions remain exposed to harvest now, decrypt later.

## KVANT-TLS-KX-CLASSICAL-FALLBACK

**Classical fallback accepted**

What it means: Modern clients negotiate post-quantum key exchange, and clients offering only classical groups still connect.

Why it matters: Clients without post-quantum support keep classical key exchange and stay exposed to harvest now, decrypt later.

## KVANT-TLS-KX-PQ-COMBINED

**Combined PQ key exchange negotiated**

What it means: A modern client negotiates a PQ group that combines ML-KEM with a classical curve.

Why it matters: The session key stays secret while either part holds, so recorded traffic is protected against a future quantum computer.

## KVANT-TLS-KX-PQ

**Post-quantum key exchange negotiated**

What it means: A modern client negotiates pure ML-KEM key exchange.

Why it matters: The key exchange resists a quantum computer. Some standards prefer ML-KEM-1024 to ML-KEM-768.

## KVANT-TLS-KX-PQ-ENFORCED

**Post-quantum key exchange enforced**

What it means: Classical-only TLS 1.3 offers and TLS 1.2 were both refused with an explicit alert.

Why it matters: No client can reach this endpoint with key exchange a quantum computer breaks. Clients without post-quantum support cannot connect.

## KVANT-TLS-KX-HRR

**Post-quantum key exchange needs a HelloRetryRequest**

What it means: A client that lists a post-quantum group but sends only a classical key share is asked to retry with the post-quantum share.

Why it matters: Such clients end up with post-quantum key exchange at the cost of one extra round trip. A client that does not retry fails to connect.

## KVANT-TLS-KX-UNKNOWN

**Key exchange inconclusive**

What it means: The probes did not produce enough evidence to say which key exchange the endpoint accepts. Timeouts, resets and silent closes are reported as inconclusive, never as unsupported.

Why it matters: An inconclusive result is not evidence of safety. Scan again from another location or with a longer timeout.

## KVANT-TLS-RSA-KEX

**Static RSA key transport accepted**

What it means: The endpoint completes TLS 1.2 handshakes with RSA key transport cipher suites.

Why it matters: RSA key transport has no forward secrecy. Anyone holding the server key, now or after a quantum computer factors it, decrypts every recorded session.

## KVANT-TLS-TLS13

**TLS 1.3 negotiated**

What it means: A current client negotiates TLS 1.3 with the endpoint.

Why it matters: PQ post-quantum key exchange is defined for TLS 1.3, so the endpoint can carry it.

## KVANT-TLS-TLS12

**TLS 1.2 accepted**

What it means: The endpoint accepts TLS 1.2.

Why it matters: TLS 1.2 has no standardised post-quantum key exchange, so every TLS 1.2 session uses classical key exchange. A client limited to TLS 1.2 is exposed to harvest now, decrypt later.

## KVANT-TLS-NO-TLS13

**TLS 1.3 not accepted**

What it means: The endpoint did not accept TLS 1.3.

Why it matters: Post-quantum key exchange is defined for TLS 1.3 only. Without TLS 1.3 the endpoint cannot offer it.

## KVANT-TLS-LEGACY

**Legacy protocol accepted**

What it means: The endpoint accepts TLS 1.1, TLS 1.0 or SSL.

Why it matters: These versions are deprecated (RFC 8996) and use constructions with known attacks. They are broken today, not only by a future quantum computer.

## KVANT-TLS-LARGE-HELLO

**PQ ClientHello fails on this path**

What it means: A ClientHello carrying an ML-KEM key share failed while a small classical ClientHello succeeded on the same endpoint.

Why it matters: PQ key shares make the ClientHello larger than one packet. Middleboxes that mishandle a split ClientHello break PQ handshakes for real clients, which then fall back or fail.

## KVANT-TLS-BACKENDS-INCONSISTENT

**Backends disagree**

What it means: Addresses behind the same name gave different key exchange results.

Why it matters: Clients reach a random backend. Some sessions get post-quantum key exchange and others do not, and results change between scans.

## KVANT-TLS-CIPHER-BROKEN

**Broken cipher suite accepted**

What it means: The endpoint accepts a cipher suite with a broken cipher, hash or MAC.

Why it matters: These suites are broken today, independent of quantum computing.

## KVANT-TLS-CIPHER

**Symmetric cipher with a 256-bit key**

What it means: The cipher uses a 256-bit key, such as AES-256-GCM or ChaCha20-Poly1305.

Why it matters: Grover's algorithm leaves a 256-bit key with ample margin, so the cipher is not part of the quantum transition.

## KVANT-TLS-SYMMETRIC-128

**128-bit symmetric cipher negotiated**

What it means: The negotiated cipher uses a 128-bit key.

Why it matters: Grover's algorithm halves symmetric security in theory. AES-128 remains acceptable to NIST; CNSA 2.0 and the Australian ISM require AES-256 for higher classifications.

## KVANT-TLS-AUTH-CLASSICAL

**Classical handshake signature**

What it means: The server proved its identity in the handshake with an RSA, ECDSA or EdDSA signature.

Why it matters: A quantum computer can forge this signature and impersonate the server. This matters from the day such a computer exists, not for traffic recorded before it.

## KVANT-TLS-AUTH-PQ

**Post-quantum handshake signature**

What it means: The server proved its identity in the handshake with ML-DSA or SLH-DSA.

Why it matters: The handshake signature cannot be forged with Shor's algorithm.

## KVANT-TLS-AUTH-BROKEN

**Broken handshake signature**

What it means: The server proved its identity with a key or hash that is already breakable, such as RSA under 2048 bits or SHA-1.

Why it matters: The server can be impersonated today, without a quantum computer.

## KVANT-TLS-CERT-CLASSICAL

**Classical certificate key**

What it means: The certificate key is RSA, ECDSA or EdDSA.

Why it matters: A quantum computer can forge signatures with this key. This matters for authentication from the day such a computer exists, not for recorded traffic.

## KVANT-TLS-CERT-BROKEN

**Broken certificate key or signature**

What it means: The certificate key is too short or its signature uses a broken hash such as SHA-1 or MD5.

Why it matters: These are breakable today, independent of quantum computing.

## KVANT-TLS-CERT-PQ

**Post-quantum certificate**

What it means: The certificate uses ML-DSA, SLH-DSA or a composite signature.

Why it matters: Signatures with this key resist a quantum computer.

## KVANT-TLS-CHAIN-CLASSICAL

**Classical signatures in the chain**

What it means: One or more certificates in the chain is signed with RSA or ECDSA.

Why it matters: Every signature in the chain must resist a quantum computer for the chain to resist forgery.

## KVANT-TLS-CHAIN-INVALID

**Chain does not validate**

What it means: The chain did not validate against the trust store used. The chain was kept and audited.

Why it matters: Clients that validate will refuse the connection, or users are trained to click through warnings.

## KVANT-TLS-CERT-PRIVATE

**Private PKI**

What it means: The chain ends in a root that is not in the public trust store used.

Why it matters: Migration to post-quantum certificates is under your own control and timeline rather than the public CAs'.

## KVANT-TLS-MLDSA-AVAILABLE

**ML-DSA authentication available**

What it means: The endpoint authenticated with ML-DSA when the client offered only ML-DSA signature schemes.

Why it matters: Clients that require post-quantum authentication can connect.

## KVANT-TLS-ECH

**Encrypted Client Hello advertised**

What it means: DNS HTTPS records advertise an ECH configuration. The HPKE KEM comes from the ECHConfig in the record.

Why it matters: ECH hides the server name. Its own key exchange is classical unless its HPKE KEM is post-quantum.

## KVANT-QUIC-KX

**HTTP/3 key exchange**

What it means: The endpoint answered a QUIC Initial packet. The key exchange group is read from the ServerHello inside it.

Why it matters: Clients that use HTTP/3 negotiate key exchange through QUIC, which may terminate on different software than TCP.

## KVANT-HTTP-HSTS

**HSTS missing or short**

What it means: The HTTPS response has no Strict-Transport-Security header, or its max-age is short.

Why it matters: Without HSTS, a client can be downgraded to plain HTTP, which bypasses any key exchange.

## KVANT-TLS-CERT-EXPIRY

**Certificate lifetime**

What it means: The certificate is expired, expires soon, or has a validity period longer than public CAs issue.

Why it matters: Expired certificates break clients. Long-lived keys extend the window in which a recorded key matters.

## KVANT-TLS-OCSP

**No OCSP stapling**

What it means: The endpoint did not staple an OCSP response.

Why it matters: Revocation status reaches clients only through a separate request, if at all.

## KVANT-SSH-KX-CLASSICAL

**SSH classical key exchange**

What it means: The SSH server offers only classical key exchange (curve25519, ECDH or DH).

Why it matters: Recorded SSH sessions, including any credentials and data typed in them, can be decrypted once a quantum computer exists.

## KVANT-SSH-KX-PQ

**SSH PQ key exchange**

What it means: The server offers mlkem768x25519-sha256 or sntrup761x25519-sha512.

Why it matters: A current OpenSSH client negotiates PQ key exchange, which protects recorded sessions.

## KVANT-SSH-KX-FALLBACK

**SSH classical fallback accepted**

What it means: The server also accepts classical key exchange for clients without PQ support.

Why it matters: Older clients keep classical key exchange and stay exposed to harvest now, decrypt later.

## KVANT-SSH-HOSTKEY-CLASSICAL

**SSH classical host key**

What it means: Host keys are RSA, ECDSA or Ed25519.

Why it matters: A quantum computer can forge host key signatures and impersonate the server.

## KVANT-SSH-BROKEN

**SSH broken algorithm offered**

What it means: The server offers a broken algorithm (SHA-1 signatures, DSA, CBC or arcfour ciphers, MD5 or 96-bit MACs).

Why it matters: These are broken today, independent of quantum computing.

## KVANT-SSH-STRICT-KEX

**SSH strict key exchange missing**

What it means: The server does not advertise kex-strict-s-v00@openssh.com.

Why it matters: Without strict key exchange the handshake is open to prefix truncation (Terrapin).

## KVANT-IKE-KX-CLASSICAL

**IKEv2 classical key exchange**

What it means: The IKEv2 responder accepted a classical Diffie-Hellman group and no ML-KEM additional key exchange.

Why it matters: Recorded IPsec traffic can be decrypted once a quantum computer exists.

## KVANT-IKE-PQ

**IKEv2 ML-KEM additional key exchange**

What it means: The responder accepted an RFC 9370 ML-KEM additional key exchange.

Why it matters: IPsec sessions get post-quantum protection.

## KVANT-IKE-LEGACY

**IKEv2 legacy proposal accepted**

What it means: The responder accepted a legacy proposal (broken group, cipher or PRF).

Why it matters: These are broken today.

## KVANT-CODE-CLASSICAL

**Quantum-exposed algorithm in code**

What it means: Source code calls a key exchange or signature algorithm that Shor's algorithm breaks.

Why it matters: Data protected by this code is exposed once a quantum computer exists. Keys and formats chosen in code are slow to change.

## KVANT-CODE-BROKEN

**Broken algorithm in code**

What it means: Source code uses a broken algorithm or parameter (MD5, SHA-1 for signatures, DES, RC4, ECB, short keys).

Why it matters: Broken today, independent of quantum computing.

## KVANT-CODE-PQ

**Post-quantum algorithm in code**

What it means: Source code uses ML-KEM, ML-DSA, SLH-DSA or one of them combined with a classical algorithm.

Why it matters: This use resists a quantum computer.

## KVANT-CONFIG-CLASSICAL

**Quantum-exposed algorithm in configuration**

What it means: A configuration file selects classical key exchange or signatures only.

Why it matters: Every connection using this configuration is exposed to harvest now, decrypt later or to forged signatures.

## KVANT-CONFIG-BROKEN

**Broken setting in configuration**

What it means: A configuration file enables a broken protocol, cipher or hash.

Why it matters: Broken today, independent of quantum computing.

## KVANT-CONFIG-PQ

**Post-quantum setting in configuration**

What it means: A configuration file selects post-quantum algorithms.

Why it matters: Connections using this configuration resist a quantum computer, as long as the software in use supports it.

## KVANT-KEY-CLASSICAL

**Classical key on disk**

What it means: A key or certificate file holds an RSA, ECDSA, EdDSA or DH key.

Why it matters: Anything this key signs or protects can be forged or decrypted once a quantum computer exists.

## KVANT-KEY-BROKEN

**Broken key on disk**

What it means: A key file holds a key that is too short, or a keystore without a password.

Why it matters: Breakable or readable today.

## KVANT-DEP-NO-PQ

**Crypto library without post-quantum support**

What it means: A cryptographic library in use is at a version without ML-KEM or ML-DSA support.

Why it matters: Code built on it has no post-quantum algorithms available at this version.

## KVANT-DEP-PQ

**Crypto library with post-quantum support**

What it means: A cryptographic library in use supports ML-KEM or ML-DSA at this version.

Why it matters: Post-quantum algorithms are available to code built on it.

## KVANT-BIN-CRYPTO

**Crypto library in a binary or image**

What it means: A binary links or embeds a cryptographic library, or carries an algorithm constant. Best effort.

Why it matters: The library version decides which algorithms the program can use.

## KVANT-CLOUD-CLASSICAL

**Cloud key or policy is classical**

What it means: A cloud key, certificate or TLS policy uses classical algorithms only.

Why it matters: Services behind it negotiate classical key exchange or sign with classical keys.

## KVANT-CLOUD-PQ

**Cloud policy with post-quantum key exchange**

What it means: A cloud TLS policy includes post-quantum key exchange.

Why it matters: Services behind it can negotiate post-quantum key exchange.

## KVANT-COVERAGE

**Scan incomplete**

What it means: Part of the target could not be assessed.

Why it matters: Findings cover only what was reached. Missing parts are not evidence of safety.

## KVANT-SVC-PLAINTEXT

**Plaintext service answers**

What it means: The service answered a standard client greeting without TLS on this port.

Why it matters: Data sent to this port crosses the network unencrypted, which exposes it today, before any quantum computer.

## KVANT-SVC-NO-TLS

**TLS not offered**

What it means: The server answered the protocol's TLS request with a refusal, or does not announce TLS support.

Why it matters: Clients of this service cannot encrypt their connection.

## KVANT-SVC-TLS-REQUIRED

**Encryption required by the server**

What it means: The server announces before login that it requires encryption.

Why it matters: Clients cannot connect in plaintext. The TLS key exchange inside still decides the quantum exposure.

## KVANT-DNSSEC-CLASSICAL

**DNSSEC signed with a classical algorithm**

What it means: The zone's DNSKEY records use RSA, ECDSA or EdDSA.

Why it matters: A quantum computer could forge signatures for the zone once it exists. Recorded data is not exposed; authenticity of future answers is.

## KVANT-DNSSEC-BROKEN

**DNSSEC signed with a deprecated algorithm**

What it means: The zone's DNSKEY records use an algorithm the IANA registry marks MUST NOT for signing.

Why it matters: Validators may treat the zone as unsigned, and some of these algorithms are already breakable.

## KVANT-DNSSEC-PQ

**DNSSEC signed with a post-quantum algorithm**

What it means: The zone's DNSKEY records include a post-quantum signature algorithm.

Why it matters: Signatures resist a quantum computer. Few validators implement these algorithms yet.

## KVANT-IDP-KEY-CLASSICAL

**Identity provider signing key is classical**

What it means: A key published in a JWKS, OIDC discovery document or SAML metadata is RSA, ECDSA or EdDSA, or the advertised token signing algorithms are.

Why it matters: A quantum computer could forge tokens and assertions signed with these keys, which grants access to every relying application.

## KVANT-IDP-KEY-BROKEN

**Identity provider key or algorithm is broken**

What it means: A published key or advertised algorithm is broken today (short RSA, SHA-1, or "none").

Why it matters: Tokens or assertions can be forged without a quantum computer.

## KVANT-IDP-KEY-PQ

**Identity provider publishes a post-quantum key**

What it means: A published key uses ML-DSA.

Why it matters: Tokens signed with it resist forgery by a quantum computer, for relying parties that accept the algorithm.

## KVANT-OTHER

**Cryptographic algorithm observed**

What it means: An algorithm was observed that no more specific finding covers.

Why it matters: The class of the algorithm and the reason for it are in the finding.
