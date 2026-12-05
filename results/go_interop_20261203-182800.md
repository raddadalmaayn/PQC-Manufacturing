# Go 1.27 checks: chaincode-side PQ verification and archive-root candidates (2026-12-03)

go version go1.27.4 linux/amd64; CIRCL v1.6.5; 13th Gen Intel(R) Core(TM) i7-13700H. Laptop, single thread.

## Interoperability (the PQ-T2 prerequisite)

- **Python → Go: 30/30 as expected.** pyca/cryptography (OpenSSL 4.1.1) signs; Go's standard `crypto/mldsa` verifies. Vectors: ML-DSA-44/65/87 with a FIPS 204 context string, Ed25519 with a context prefix, the hybrid Ed25519+ML-DSA composites, and real log artifacts (a print-job statement, an ML-DSA-44 checkpoint, a witness cosignature). Negative cases: message changed, wrong context, ML-DSA part zeroed, Ed25519 part presented alone; all rejected.
- **Go → Python: 14/14 as expected** (valid and bit-flipped signatures for all seven formats).
- So a Go chaincode built with Go 1.27 can verify the PQ log's statements at endorsement time without any third-party library; Fabric's own BCCSP took the same route (fabric-lib-go PR #59).

## Verification cost (median, µs per signature, 459 B message)

| Algorithm | Go 1.27 (crypto/mldsa, crypto/ed25519) | Python (pyca / OpenSSL 4.1.1) |
|---|---:|---:|
| Ed25519 | 83.3 | 184.8 |
| ML-DSA-44 | 191.6 | 94.5 |
| ML-DSA-65 | 310.5 | 149.8 |
| ML-DSA-87 | 489.3 | 245.1 |
| Ed25519+ML-DSA-44 | 269.3 | 303.5 |
| Ed25519+ML-DSA-65 | 384.7 | 319.6 |
| Ed25519+ML-DSA-87 | 552.1 | 430.5 |

Python figures are from `results/bench_latest.json` (different process, same laptop). Go's standard-library ML-DSA verifies about 2.1x as slowly as OpenSSL's here. Even so, one hybrid Ed25519+ML-DSA-65 verification in Go (385 µs) is about 6% of the 6.7 ms that the T2 endorsement-time checks already add (JMMP README).

## Archive-root candidates (RQ3)

| Algorithm | Assumption | Public key (B) | Signature (B) | Sign (ms) | Verify (ms) |
|---|---|---:|---:|---:|---:|
| Ed25519 | elliptic curve (not quantum-safe) | 32 | 64 | 0.04 | 0.081 |
| ML-DSA-87 | module lattices | 2592 | 4,627 | 0.86 | 0.468 |
| SLH-DSA-SHA2-128s | hash functions only | 32 | 7,856 | 535.82 | 0.530 |
| SLH-DSA-SHA2-128f | hash functions only | 32 | 17,088 | 26.55 | 1.488 |
| SLH-DSA-SHAKE-128s | hash functions only | 32 | 7,856 | 1499.36 | 1.469 |
| SLH-DSA-SHAKE-128f | hash functions only | 32 | 17,088 | 70.56 | 4.493 |
| SLH-DSA-SHA2-192s | hash functions only | 48 | 16,224 | 1138.03 | 0.995 |
| SLH-DSA-SHA2-256s | hash functions only | 64 | 29,792 | 1018.79 | 1.421 |
| SLH-DSA-SHA2-256f | hash functions only | 64 | 49,856 | 94.97 | 2.507 |

An archive root signs one checkpoint per renewal epoch, so slow signing is affordable; what matters is that its security rests on a different assumption from the lattice schemes used everywhere else. SLH-DSA rests on hash functions only. Medians over few runs for the slow 's' variants (see n_sign in the JSON).

**Archive-root choice (proposal):** SLH-DSA-SHA2-128s. It has a 32 B public key and a 7,856 B signature, and verifies in 0.53 ms, close to ML-DSA-87 (0.47 ms). Signing takes about 0.5 s, which is fine once per epoch. Where category 5 is required (CNSA 2.0 level), SLH-DSA-SHA2-256s costs 29,792 B and 1.4 ms per verification. The SHA2 variants verify faster than the SHAKE ones in this implementation. LMS/XMSS (stateful) were not measured: CIRCL has no implementation, and their state management suits firmware signing (§2 of SCOPE.md) better than a log root.

