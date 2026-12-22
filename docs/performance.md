# Performance: where kvant's time goes

Measured on the lab machine with kvant's own timer (`KVANT_TIMING=1`).

- Date: 2026-12-22
- kvant: 0.1.0 on Python 3.13.18
- Lab: alpine:3.25.1 with openssl 3.5.10-r0, openssh-server 10.6_p2-r0, python3 3.14.11-r0
- Hardware: AMD EPYC 7763 64-Core Processor, 2 logical cores, 8 GB RAM, Linux 7.0.0-1024-azure
- Timed runs per measurement: 5, median reported

## Start-up

| Command | Wall-clock |
| --- | ---: |
| `python -c pass` (the interpreter alone) | 13.6 ms |
| `kvant --version` | 12.2 ms |

- Target, `kvant --version` under 80 ms: **met** (12.2 ms).
- Target, a single scan reaches its first connection under 80 ms after the process starts: **not met** (116.6 ms).

## One scan, phase by phase (hybrid-preferred)

Measured by kvant's own timer (`KVANT_TIMING`), which reads the clock at the end of each phase. The first phase starts when the parent process starts kvant, so it includes the interpreter.

| Phase | Time | Elapsed since process start |
| --- | ---: | ---: |
| interpreter and package | 26.8 ms | 26.8 ms |
| arguments | 6.1 ms | 32.9 ms |
| scan set up | 62.8 ms | 96.7 ms |
| first connection | 19.8 ms | 116.6 ms |
| probing | 67.4 ms | 183.0 ms |
| findings and scoring | 10.8 ms | 194.3 ms |
| history | 0.0 ms | 194.3 ms |
| output | 1.7 ms | 196.4 ms |

- interpreter and package: Python starts and finds kvant.
- arguments: the command line module loads and the arguments are read.
- scan set up: the scan engine loads and the targets and limits are read.
- first connection: the TLS code and probe definitions load; ends when the first connection opens.
- probing: every probe to the endpoint, and loading the certificate parser once there is an answer.
- findings and scoring, history, output: after the last probe. The process then exits without unloading its modules one by one.

## All 12 lab endpoints in one run, phase by phase

| Phase | Time | Elapsed since process start |
| --- | ---: | ---: |
| interpreter and package | 28.1 ms | 28.1 ms |
| arguments | 6.3 ms | 34.4 ms |
| scan set up | 66.2 ms | 100.5 ms |
| first connection | 19.7 ms | 120.3 ms |
| probing | 605.3 ms | 727.4 ms |
| findings and scoring | 18.1 ms | 747.4 ms |
| history | 0.0 ms | 747.4 ms |
| output | 8.9 ms | 756.8 ms |

## What a scan loads

Own load time by top-level package for the single scan above, from `python -X importtime`: 288 modules, 158.2 ms in all. The interpreter's tracing adds to these figures, so they sum to more than the phases above.

| Package | Load time |
| --- | ---: |
| cryptography | 40.5 ms |
| kvant | 30.0 ms |
| asyncio | 13.4 ms |
| textwrap | 3.4 ms |
| typing | 2.8 ms |
| importlib | 2.6 ms |
| re | 2.3 ms |
| ssl | 2.3 ms |
| inspect | 2.3 ms |
| _ssl | 2.1 ms |
| logging | 1.9 ms |
| json | 1.7 ms |
| enum | 1.6 ms |
| socket | 1.6 ms |

## What is loaded only when used

- The web console (Starlette, Jinja2, uvicorn): `kvant web`.
- Report writers: each of HTML, CBOM, SARIF, CSV and JSON lines only when that format is asked for.
- The terminal renderer (rich): not with `-qq`, which writes results to files and prints errors only.
- The certificate parser (cryptography.x509): after an endpoint has answered.
- The YAML parser: only for a data file that is not in the parse cache yet.
- The history, the gate, git and container code: only for the commands and options that use them.
