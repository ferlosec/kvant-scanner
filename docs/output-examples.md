# Output examples

Terminal output from the lab, 100 columns, `--plain`. Each verdict traces to a line in the evidence block
under its service; the JSON holds the probe ID for each line in `details.evidence`.

## Mixed backends

One name, two addresses: 127.0.0.1 negotiates X25519MLKEM768, 127.0.0.2 is classical. The service takes the
worst address.

```
$ kvant lab-mixed.kvant.test:24440 --plain -q
+- Scan -------------------------------------------------------------------------------------------+
| lab-mixed.kvant.test:24440   1 service   2 addresses   9 probes   0.1s                           |
+--------------------------------------------------------------------------------------------------+
+- Services ---------------------------------------------------------------------------------------+
| VERDICT         SCORE SERVICE         NEGOTIATED     PREFERRED      FALLBACK AUTH      ADDRESSES |
| CLASSICAL ONLY    435 lab-mixed.      X25519MLKEM768 X25519MLKEM768 yes      CLASSICAL 1 of 2 PQ |
|                       kvant.test                                                                 |
|                       :24440                                                                     |
|   Key exchange    CLASSICAL ONLY                                                                 |
|     negotiated    X25519MLKEM768, TLS 1.3, completed handshake, browser-like offer               |
|     preferred     X25519MLKEM768                                                                 |
|     PQ groups     +X25519MLKEM768  -SecP256r1MLKEM768  -SecP384r1MLKEM1024  -MLKEM768            |
|                   -MLKEM1024                                                                     |
|     HRR           not needed      TLS 1.2  accepted      TLS 1.0/1.1  refused                    |
|                   static RSA  accepted                                                           |
|     fallback      classical-only client connects                                                 |
|   Authentication  CLASSICAL                                                                      |
|     certificate   RSA-2048, rsa_pss_rsae_sha256, self-signed, leaf expires in 364 days           |
|     ML-DSA        not offered when requested                                                     |
|   Addresses       127.0.0.1 PQ NEGOTIATED   127.0.0.2 CLASSICAL ONLY                             |
+--------------------------------------------------------------------------------------------------+
+- Domain -----------------------------------------------------------------------------------------+
| lab-mixed.kvant.test  DNSSEC  not looked up                                                      |
+--------------------------------------------------------------------------------------------------+
+- Not probed -------------------------------------------------------------------------------------+
| Every group, cipher suite and TLS 1.0 alone not probed. Enable with --full.                      |
| Fallback on other addresses not probed. Enable with --full.                                      |
| Names from certificate transparency not probed. Enable with --discover.                          |
+--------------------------------------------------------------------------------------------------+
+- Clients ----------------------------------------------------------------------------------------+
| lab-mixed.kvant.test:24440  X25519MLKEM768 on some addresses Chrome, Firefox, Safari, OpenSSL,   |
|                             Go, Java                                                             |
+--------------------------------------------------------------------------------------------------+
+- Readiness --------------------------------------------------------------------------------------+
| 435 of 750   grade C   13 of 24 requirements met, 0 in part   1 of 2 scored                      |
| Key exchange                     515  #####################---------  8/18                       |
| Authentication                   547  ######################--------  7/15                       |
| Certificate chain                571  #######################-------  9/17                       |
| Symmetric                        750  ##############################  8/8                        |
| Protocol                         750  ##############################  6/6                        |
|                                                                                                  |
| Standards                                                                                        |
| CNSA 2.0                         250  ##########--------------------  1/3                        |
| EU PQC roadmap                     0  ------------------------------  0/1                        |
| FIPS 140-3                       750  ##############################  1/1                        |
| ASD ISM                          514  #####################---------  3/5                        |
| ISO 27001                        667  ###########################---  1/2                        |
| UK NCSC PQC migration timelines    0  ------------------------------  0/1                        |
| NIST IR 8547                       0  ------------------------------  0/2                        |
| NIST SP 800-131A                 750  ##############################  3/3                        |
| NIST SP 800-52                   750  ##############################  1/1                        |
| PCI DSS                          600  ########################------  2/3                        |
| SOC 2                            500  ####################----------  1/2                        |
+--------------------------------------------------------------------------------------------------+
+- Deadlines --------------------------------------------------------------------------------------+
| STANDARD                          DATE              LEFT   SERVICES                              |
| PCI DSS                           2025-03-31      passed          1                              |
| ASD ISM                           2030-12-31   1470 days          1                              |
| NIST IR 8547                      2030-12-31   1470 days          1                              |
| CNSA 2.0                          2033-12-31   2566 days          1                              |
| EU PQC roadmap                    2035-12-31   3296 days          1                              |
| UK NCSC PQC migration timelines   2035-12-31   3296 days          1                              |
| ISO 27001                                        no date          1                              |
| SOC 2                                            no date          1                              |
+--------------------------------------------------------------------------------------------------+
+- Findings ---------------------------------------------------------------------------------------+
| MEDIUM  KVANT-TLS-AUTH-CLASSICAL  Classical handshake signature                                  |
|         lab-mixed.kvant.test:24440: Handshake signature rsa_pss_rsae_sha256, key RSA-2048. A     |
|         quantum computer can forge this signature and impersonate the server.                    |
| MEDIUM  KVANT-TLS-BACKENDS-INCONSISTENT  Backends disagree                                       |
|         lab-mixed.kvant.test:24440. Clients reach a random backend.                              |
| MEDIUM  KVANT-TLS-CERT-CLASSICAL  Classical certificate key                                      |
|         lab-mixed.kvant.test:24440: Certificate key RSA-2048. A quantum computer can forge       |
|         signatures with this key.                                                                |
| MEDIUM  KVANT-TLS-KX-CLASSICAL  Classical key exchange only                                      |
|         lab-mixed.kvant.test:24440: Key exchange x25519. Sessions recorded today can be          |
|         decrypted once a cryptographically relevant quantum computer exists.                     |
| LOW     KVANT-TLS-KX-CLASSICAL-FALLBACK  Classical fallback accepted                             |
|         lab-mixed.kvant.test:24440: x25519. Clients without post-quantum support keep classical  |
|         key exchange and stay exposed to harvest now, decrypt later.                             |
| LOW     KVANT-TLS-RSA-KEX  Static RSA key transport accepted                                     |
|         lab-mixed.kvant.test:24440: RSA key transport accepted. RSA key transport has no forward |
|         secrecy.                                                                                 |
+--------------------------------------------------------------------------------------------------+
+- Summary ----------------------------------------------------------------------------------------+
| CLASSICAL ONLY overall, readiness 435 of 750, 13 of 24 requirements met and 0 in part.           |
| lab-mixed.kvant.test:24440 gives current clients classical key exchange, so traffic recorded now |
| can be decrypted later; lab-mixed.kvant.test:24440 differs by address: 127.0.0.1 PQ NEGOTIATED,  |
| 127.0.0.2 CLASSICAL ONLY. Authentication is CLASSICAL. ASD ISM falls on 2030-12-31, 1470 days    |
| away, and applies to the service.                                                                |
+--------------------------------------------------------------------------------------------------+
```

## PQ supported, not preferred

The server accepts X25519MLKEM768 when asked for it alone and picks X25519 from a browser-like offer.

```
$ kvant 127.0.0.1:24437 --plain -q
+- Scan -------------------------------------------------------------------------------------------+
| 127.0.0.1:24437   1 service   1 address   8 probes   0.1s                                        |
+--------------------------------------------------------------------------------------------------+
+- Services ---------------------------------------------------------------------------------------+
| VERDICT        SCORE  SERVICE          NEGOTIATED  PREFERRED  FALLBACK  AUTH                     |
| PQ SUPPORTED,    435  127.0.0.1:24437  x25519      x25519     yes       CLASSICAL                |
| NOT USED                                                                                         |
|   Key exchange    PQ SUPPORTED, NOT USED                                                         |
|     negotiated    x25519, TLS 1.3, completed handshake, browser-like offer                       |
|     preferred     x25519                                                                         |
|     PQ groups     +X25519MLKEM768  -SecP256r1MLKEM768  -SecP384r1MLKEM1024  -MLKEM768            |
|                   -MLKEM1024                                                                     |
|     HRR           not needed      TLS 1.2  accepted      TLS 1.0/1.1  refused                    |
|                   static RSA  accepted                                                           |
|     fallback      classical-only client connects                                                 |
|   Authentication  CLASSICAL                                                                      |
|     certificate   RSA-2048, rsa_pss_rsae_sha256, self-signed, leaf expires in 364 days           |
|     ML-DSA        not offered when requested                                                     |
+--------------------------------------------------------------------------------------------------+
+- Not probed -------------------------------------------------------------------------------------+
| Every group, cipher suite and TLS 1.0 alone not probed. Enable with --full.                      |
| Names from certificate transparency not probed. Enable with --discover.                          |
+--------------------------------------------------------------------------------------------------+
+- Clients ----------------------------------------------------------------------------------------+
| 127.0.0.1:24437  x25519 Chrome, Firefox, Safari, OpenSSL, Go, Java                               |
+--------------------------------------------------------------------------------------------------+
+- Readiness --------------------------------------------------------------------------------------+
| 435 of 750   grade C   13 of 24 requirements met, 0 in part   1 of 1 scored                      |
| Key exchange                     515  #####################---------  8/18                       |
| Authentication                   547  ######################--------  7/15                       |
| Certificate chain                571  #######################-------  9/17                       |
| Symmetric                        750  ##############################  8/8                        |
| Protocol                         750  ##############################  6/6                        |
|                                                                                                  |
| Standards                                                                                        |
| CNSA 2.0                         250  ##########--------------------  1/3                        |
| EU PQC roadmap                     0  ------------------------------  0/1                        |
| FIPS 140-3                       750  ##############################  1/1                        |
| ASD ISM                          514  #####################---------  3/5                        |
| ISO 27001                        667  ###########################---  1/2                        |
| UK NCSC PQC migration timelines    0  ------------------------------  0/1                        |
| NIST IR 8547                       0  ------------------------------  0/2                        |
| NIST SP 800-131A                 750  ##############################  3/3                        |
| NIST SP 800-52                   750  ##############################  1/1                        |
| PCI DSS                          600  ########################------  2/3                        |
| SOC 2                            500  ####################----------  1/2                        |
+--------------------------------------------------------------------------------------------------+
+- Deadlines --------------------------------------------------------------------------------------+
| STANDARD                          DATE              LEFT   SERVICES                              |
| PCI DSS                           2025-03-31      passed          1                              |
| ASD ISM                           2030-12-31   1470 days          1                              |
| NIST IR 8547                      2030-12-31   1470 days          1                              |
| CNSA 2.0                          2033-12-31   2566 days          1                              |
| EU PQC roadmap                    2035-12-31   3296 days          1                              |
| UK NCSC PQC migration timelines   2035-12-31   3296 days          1                              |
| ISO 27001                                        no date          1                              |
| SOC 2                                            no date          1                              |
+--------------------------------------------------------------------------------------------------+
+- Findings ---------------------------------------------------------------------------------------+
| MEDIUM  KVANT-TLS-AUTH-CLASSICAL  Classical handshake signature                                  |
|         127.0.0.1:24437: Handshake signature rsa_pss_rsae_sha256, key RSA-2048. A quantum        |
|         computer can forge this signature and impersonate the server.                            |
| MEDIUM  KVANT-TLS-CERT-CLASSICAL  Classical certificate key                                      |
|         127.0.0.1:24437: Certificate key RSA-2048. A quantum computer can forge signatures with  |
|         this key.                                                                                |
| MEDIUM  KVANT-TLS-KX-CLASSICAL  Classical key exchange only                                      |
|         127.0.0.1:24437: Key exchange x25519. Sessions recorded today can be decrypted once a    |
|         cryptographically relevant quantum computer exists.                                      |
| MEDIUM  KVANT-TLS-KX-PQ-NOT-NEGOTIATED  Post-quantum key exchange available but not negotiated   |
|         127.0.0.1:24437: Post-quantum group supported but not negotiated by a typical client.    |
|         Browsers and libraries that offer PQ groups still receive classical key exchange, so     |
|         their sessions remain exposed to harvest now, decrypt later.                             |
| LOW     KVANT-TLS-RSA-KEX  Static RSA key transport accepted                                     |
|         127.0.0.1:24437: RSA key transport accepted. RSA key transport has no forward secrecy.   |
+--------------------------------------------------------------------------------------------------+
+- Summary ----------------------------------------------------------------------------------------+
| PQ SUPPORTED, NOT USED overall, readiness 435 of 750, 13 of 24 requirements met and 0 in part.   |
| 127.0.0.1:24437 gives current clients classical key exchange, so traffic recorded now can be     |
| decrypted later. Authentication is CLASSICAL. ASD ISM falls on 2030-12-31, 1470 days away, and   |
| applies to the service.                                                                          |
+--------------------------------------------------------------------------------------------------+
```
