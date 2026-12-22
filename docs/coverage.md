# Coverage

What each scan area can and cannot see. The same text is attached to every asset of that area (`details.coverage` in JSON) and comes from `src/kvant/data/coverage.yaml`.

## TLS

Sees: Key exchange groups (supported, negotiated, preferred, fallback), protocol versions, the certificate chain the server sends, its validation, ML-DSA authentication when offered, cipher suites the probes negotiate, and HTTP headers on HTTPS.

Cannot see: Configuration a server applies only to other client names or client certificates, cipher suites the probes did not negotiate (without --full), and keys behind a TLS-terminating load balancer.

## SSH

Sees: Every algorithm the server lists, the key exchange it completes with KVANT, the host key and its signature.

Cannot see: User keys, authorised_keys and per-user server settings; host keys of other types the server holds but did not use.

## QUIC (HTTP/3)

Sees: The key exchange group in the server's first QUIC Initial packets when HTTP/3 is advertised.

Cannot see: The rest of the QUIC handshake and the certificate sent over QUIC.

## Mail

Sees: STARTTLS and implicit TLS on SMTP, submission, IMAP and POP3, through the same TLS probes; MX hosts in scope.

Cannot see: Whether mail is relayed onward over TLS, MTA-STS or DANE policy enforcement, and stored mail encryption.

## Message brokers

Sees: TLS on Kafka, RabbitMQ (AMQPS), MQTT and Redis TLS ports, and whether the plaintext Kafka, AMQP and Redis ports answer a standard client greeting.

Cannot see: Broker-internal replication links, client certificate requirements before the handshake, and authorisation settings.

## Databases

Sees: Whether PostgreSQL and MySQL offer TLS (before login), whether SQL Server requires encryption (PRELOGIN), whether MongoDB and Redis answer in plaintext, and the TLS probes where TLS is offered.

Cannot see: Whether a database rejects plaintext logins (that is decided after authentication for PostgreSQL and MySQL), data-at-rest encryption, and SQL Server TLS details (TLS runs inside TDS).

## DNSSEC

Sees: DNSKEY algorithms of in-scope zones.

Cannot see: Whether resolvers validate, and key rollover state.

## Identity providers

Sees: Signing keys published in OIDC discovery and JWKS, advertised token signing algorithms, and certificates in SAML metadata given as a URL target.

Cannot see: Keys used only internally, token encryption keys not published, and which key an issuer is currently signing with.

## Container images

Sees: Packages in image layers (dpkg and apk databases) and SBOM files, matched against library versions with post-quantum support.

Cannot see: Statically linked or vendored crypto without package metadata, runtime configuration, and images that cannot be pulled.

## Cloud and key management

Sees: Key specs and certificate key types through read-only list and get calls (AWS, Azure Key Vault, Google Cloud KMS, Vault transit, Kubernetes TLS secrets and cert-manager Certificates).

Cannot see: Key material, how keys are used by applications, keys in accounts or namespaces not given, and anything the credentials cannot list.

## Code

Sees: Crypto API calls with file and line in Python, JavaScript and TypeScript, Java, Kotlin, Go, C#, C and C++, Rust, PHP and Ruby; constants followed across files; test, example and vendored code; security and non-security use.

Cannot see: Values computed at run time, crypto chosen by configuration outside the repository, and dynamic loading.

## Credentials for cloud targets

| Target | Variables |
|---|---|
| `aws:PROFILE` | the standard AWS chain (environment, shared config, instance role) |
| `azure-kv:VAULT` | `KVANT_AZURE_TOKEN` (an access token for https://vault.azure.net) |
| `gcp-kms:projects/P/locations/L/keyRings/R` | `KVANT_GCP_TOKEN` or `GOOGLE_OAUTH_ACCESS_TOKEN` |
| `vault:MOUNT` | `VAULT_ADDR` and `VAULT_TOKEN` (or `KVANT_VAULT_ADDR`, `KVANT_VAULT_TOKEN`), `VAULT_CACERT` |
| `k8s:NAMESPACE` or `k8s:*` | `KVANT_K8S_API`, `KVANT_K8S_TOKEN`, `KVANT_K8S_CA`, or the in-cluster service account |

Tokens can also go in the owner-only config file (`azure_token`, `gcp_token`, `vault_token`, `k8s_token`). They are never logged or written to results. With a scope file, each target must be listed under `cloud:`.
