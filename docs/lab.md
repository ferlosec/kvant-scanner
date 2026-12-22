# Validation lab

`src/kvant/data/lab.yaml` defines servers with known cryptography on one pinned upstream image (Alpine 3.25.1 with
OpenSSL 3.5.10, OpenSSH 10.6p2 and Python 3.14.11 from the Alpine package index). Every release checks that each
profile is classified correctly.

| Profile | Service | Port | Configuration | A correct scan shows |
|---|---|---|---|---|
| hybrid-preferred | tls-hybrid | 24431 | OpenSSL 3.5 defaults, RSA-2048 certificate | X25519MLKEM768 negotiated, classical fallback accepted; PQ NEGOTIATED |
| pure-ml-kem | tls-mlkem | 24432 | `-groups MLKEM768` | MLKEM768 accepted on its own; a browser-class offer gets no TLS 1.3 |
| classical-only | tls-classical | 24433 | `-groups x25519:secp256r1`, ECDSA P-256 | every post-quantum group refused; CLASSICAL ONLY |
| legacy-tls | tls-weak | 24434 | TLS 1.0 only, RSA key transport, RSA-1024 SHA-1 certificate | CLASSICAL ONLY, HIGH findings |
| ssh-pq | ssh-pq | 24435 | OpenSSH 10.6 defaults | mlkem768x25519-sha256 negotiated |
| ssh-classical | ssh-classical | 24436 | `KexAlgorithms=curve25519-sha256` | classical key exchange only |
| hybrid-available-not-preferred | tls-not-preferred | 24437 | `-groups x25519:X25519MLKEM768 -serverpref` | X25519MLKEM768 accepted, X25519 negotiated; PQ SUPPORTED, NOT USED |
| pq-requires-hello-retry-request | tls-hrr | 24438 | `-groups SecP384r1MLKEM1024:x25519` | SecP384r1MLKEM1024 accepted through a HelloRetryRequest, X25519 negotiated |
| private-ca | tls-private-ca | 24439 | leaf and root from a CA made in the container | chain kept and audited, private PKI, root key reported |
| mixed-backends | tls-mixed-a, tls-mixed-b | 24440 on 127.0.0.1 and 127.0.0.2 | one name, a PQ server and a classical server | 1 of 2 addresses PQ, backends disagree; CLASSICAL ONLY |
| hybrid-enforced | tls-pq-only | 24442 | `-groups X25519MLKEM768 -tls1_3` | X25519MLKEM768 negotiated; classical-only TLS 1.3, TLS 1.2 and older refused; PQ REQUIRED |
| starttls-mail | smtp-starttls | 24441 | SMTP with STARTTLS (`lab/starttls.py`) | X25519MLKEM768 negotiated after STARTTLS |

```
kvant lab compose -o lab/docker-compose.yml
docker compose -f lab/docker-compose.yml up -d
kvant lab verify
```

Ports bind to loopback addresses only. `kvant lab verify` scans the lab and compares each expectation; it exits 1
on any mismatch. The `lab` workflow runs it on changes to data or network code, on main and on every release tag,
and checks that `lab/docker-compose.yml` matches the data file. To move to newer upstream versions, update
`images.base` in `lab.yaml` (image tag and package versions with sources), regenerate the compose file and run the
lab.

## Timing

`docs/performance.md` holds kvant's start-up, phase by phase, from its own timer. Any scan prints the same phases
with `KVANT_TIMING=1`.

## Web console check

`lab/console_check.py` drives the web console in a real browser (Playwright with Chromium): the search palette
(open with `/` and `Ctrl K`, filter, move, open, close) and a scan started from the console with its live progress
through to the result. It is not part of the test suite because it needs a browser.

```
kvant web --port 8787 &
python lab/console_check.py http://127.0.0.1:8787 OUTDIR 127.0.0.1:24431,127.0.0.1:24433
```
