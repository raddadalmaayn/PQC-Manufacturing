# Benchmark (2026-12-03T00:26:39-0700)

Machine: 13th Gen Intel(R) Core(TM) i7-13700H; Python 3.12.3; cryptography 51.0.0; OpenSSL 4.1.1 1 Dec 2026. Single thread, median (p95) in ms, N=400. Laptop only: Pi 5 recorder and Fabric peer not measured.

## Signatures (device signs the job statement)

Statement 459 B; full v1 payload 13205 B.

| Algorithm | PQ | Public key (B) | Signature (B) | Sign stmt | Verify stmt | Sign payload | Verify payload |
|---|---|---:|---:|---:|---:|---:|---:|
| Ed25519 | no | 32 | 64 | 0.063 (0.069) | 0.185 (0.207) | 0.126 (0.142) | 0.217 (0.250) |
| ES256 | no | 33 | 71 | 0.049 (0.055) | 0.176 (0.199) | 0.062 (0.069) | 0.197 (0.223) |
| ML-DSA-44 | yes | 1312 | 2420 | 0.255 (0.726) | 0.095 (0.108) | 0.272 (0.707) | 0.140 (0.159) |
| ML-DSA-65 | yes | 1952 | 3309 | 0.407 (1.160) | 0.150 (0.171) | 0.461 (1.122) | 0.205 (0.228) |
| ML-DSA-87 | yes | 2592 | 4627 | 0.491 (1.211) | 0.245 (0.276) | 0.573 (1.258) | 0.306 (0.336) |
| Ed25519+ML-DSA-44 | yes | 1344 | 2484 | 0.315 (0.751) | 0.303 (0.340) | 0.442 (0.957) | 0.355 (0.399) |
| Ed25519+ML-DSA-65 | yes | 1984 | 3373 | 0.502 (1.349) | 0.320 (0.356) | 0.549 (1.179) | 0.426 (0.467) |
| Ed25519+ML-DSA-87 | yes | 2624 | 4691 | 0.559 (1.157) | 0.430 (0.499) | 0.649 (1.320) | 0.506 (0.568) |

## Transparency log

- Admission with signature checks: **1749.8 entries/s** (4001 synthetic entries, 2.287 s); a hybrid job entry is 11231 B as JSON with hex fields.
- Auditor replay (same checks): **1750.8 entries/s**.
- Checkpoint sign (ML-DSA-44): 0.2423 ms; witness cosign: 0.3368 ms; auditor accepts checkpoint with 3 cosignatures: 0.4156 ms.

| Leaves | Build + root (s) | Inclusion proof (B) | Verify inclusion (ms) | Consistency proof (B) | Verify consistency (ms) |
|---:|---:|---:|---:|---:|---:|
| 1,000 | 0.002 | 320 | 0.0119 | 288 | 0.0144 |
| 10,000 | 0.027 | 448 | 0.0159 | 384 | 0.0162 |
| 100,000 | 0.3 | 544 | 0.0176 | 448 | 0.0181 |

## Sealing (HPKE)

| Suite | PQ | Overhead (B) | Item | Plaintext (B) | Seal | Open |
|---|---|---:|---|---:|---:|---:|
| hybrid-768 | yes | 1136 | bundle_cube_done payload | 13205 | 0.204 (0.230) | 0.130 (0.145) |
| hybrid-768 | yes | 1136 | calibration_cube_20mm.gcode | 20076 | 0.221 (0.238) | 0.156 (0.166) |
| cnsa-1024 | yes | 1681 | bundle_cube_done payload | 13205 | 0.833 (0.943) | 0.574 (0.671) |
| cnsa-1024 | yes | 1681 | calibration_cube_20mm.gcode | 20076 | 0.890 (1.015) | 0.572 (0.672) |
| pq-1024 | yes | 1584 | bundle_cube_done payload | 13205 | 0.113 (0.136) | 0.093 (0.109) |
| pq-1024 | yes | 1584 | calibration_cube_20mm.gcode | 20076 | 0.124 (0.147) | 0.095 (0.105) |
| x25519 | no | 48 | bundle_cube_done payload | 13205 | 0.142 (0.168) | 0.091 (0.097) |
| x25519 | no | 48 | calibration_cube_20mm.gcode | 20076 | 0.143 (0.180) | 0.089 (0.099) |
