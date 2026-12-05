# RQ1: TLS overhead of the distributed PQ log

Back-to-back passes in one session on the four-org LAN (log D2, witnesses D1/D3/D4, client D1). Python 3.12 links OpenSSL 3.0.13 on every desktop, so TLS 1.3 negotiates classical x25519 (measured from the handshakes). Connections are kept alive: the handshake is paid once per connection, each operation pays record protection. Raw capture deleted after parsing.

| Pass | OK/err. | Commit p50 (ms) | Commit p95 (ms) | Admit p50 (ms) | Witness round (ms) | Ops/s |
|---|---|---|---|---|---|---|
| HTTP (plain) | 500/0 | 64.38 | 67.4 | 6.72 | 4.061 | 15.59 |
| TLS (TLSv1.3) | 500/0 | 64.75 | 67.72 | 6.72 | 4.335 | 15.53 |

TLS minus HTTP: {'commit_p50_ms': 0.37, 'commit_mean_ms': 0.25, 'witness_round_ms': 0.274, 'admit_p50_ms': 0.0}.

Handshakes captured on D1:

- laptop -> witness on D1: x25519 (TLS_AES_256_GCM_SHA384); offered x25519, secp256r1, x448, secp521r1, secp384r1, ffdhe2048, ffdhe3072, ffdhe4096, ffdhe6144, ffdhe8192
- D1 -> log on D2: x25519 (TLS_AES_256_GCM_SHA384); offered x25519, secp256r1, x448, secp521r1, secp384r1, ffdhe2048, ffdhe3072, ffdhe4096, ffdhe6144, ffdhe8192
- D2 -> witness on D1: x25519 (TLS_AES_256_GCM_SHA384); offered x25519, secp256r1, x448, secp521r1, secp384r1, ffdhe2048, ffdhe3072, ffdhe4096, ffdhe6144, ffdhe8192
