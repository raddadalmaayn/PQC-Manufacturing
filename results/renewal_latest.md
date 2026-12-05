# RQ3: evidence renewal with witnessed PQ timestamps

Logical time; retirement dates are scenario parameters. The data object is the real Ender-3 bundle; forgeries use a stand-in device key. W9 is a stated limitation: an unpublished witness-key theft is not detectable from the evidence record alone.

Planned retirements (logical time): {'Ed25519': 1000, 'ML-DSA-44': 2000, 'ML-DSA-87': None, 'SLH-DSA-SHA2-128s': None, 'SLH-DSA-SHAKE-128s': None, 'sha256': 3000, 'sha3_512': None, 'shake256': None}.

Lattice break: {'Ed25519': 1000, 'ML-DSA-44': 1800, 'ML-DSA-87': 1800, 'SLH-DSA-SHA2-128s': None, 'SLH-DSA-SHAKE-128s': None, 'sha256': 3000, 'sha3_512': None, 'shake256': None}. A signature algorithm falls with its hash: {'ML-DSA-44': 'shake256', 'ML-DSA-87': 'shake256', 'SLH-DSA-SHA2-128s': 'sha256', 'SLH-DSA-SHAKE-128s': 'shake256'}.

Quorum 2 of 3 witnesses per time-stamp log.

| | Group | Check | Expected | Observed | Reason |
|---|---|---|---|---|---|
| R1 | planned | initial stamp only, verified at t=500 | VALID | VALID | valid; attested times [100] |
| R2 | planned | after Q-day for Ed25519 (t=1200): signature attested at t=100 | VALID | VALID | valid; attested times [100] |
| R3 | planned | t=2100, ML-DSA-44 retired, never renewed | INVALID | INVALID | step 0: ML-DSA-44 retired at 2000 before it was renewed (next 2100) |
| R4 | planned | t=2100, timestamp renewal to ML-DSA-87 at t=1500 | VALID | VALID | valid; attested times [100, 1500] |
| R5 | planned | t=3100, SHA-256 retired, no hash renewal | INVALID | INVALID | step 1: sha256 retired at 3000 before it was renewed (next 3100) |
| R6 | planned | t=3100, hash renewal to SHA3-512 at t=2500 | VALID | VALID | valid; attested times [100, 1500, 2500] |
| R7 | planned | renewal done too late (t=2200, after ML-DSA-44 retired) | INVALID | INVALID | step 0: ML-DSA-44 retired at 2000 before it was renewed (next 2200) |
| R8 | planned | one byte of the record changed | INVALID | INVALID | step 0 (initial): digest not in the stamped checkpoint |
| R9 | planned | Q-day forgery with a valid Ed25519 signature, stamped at t=1100 | INVALID | INVALID | record first attested at 1100, after Ed25519 was retired (1000) |
| R10 | planned | back-dated cosignatures from witnesses the operator controls | INVALID | INVALID | step 0 (initial): only 0 trusted witness cosignatures |
| R11 | lattice | renewed within lattices (ML-DSA-44 -> ML-DSA-87 at t=1500) | INVALID | INVALID | step 1: ML-DSA-87 retired at 1800 before it was renewed (next 2100) |
| R12 | lattice | renewed into SLH-DSA-SHA2-128s at t=1500, before the break | VALID | VALID | valid; attested times [100, 1500] |
| R13 | lattice | renewed into SLH-DSA at t=1900, after the break | INVALID | INVALID | step 0: ML-DSA-44 retired at 1800 before it was renewed (next 1900) |
| R14 | lattice | lattice chain plus a parallel SLH-DSA chain from t=100 | VALID | VALID | lattice: step 1: ML-DSA-87 retired at 1800 before it was renewed (next 2100); hash-based: valid; attested times [100] |
| R15 | lattice | t=3100: SHA-256 retired; SLH-DSA-SHA2 chain without hash renewal | INVALID | INVALID | step 0: SLH-DSA-SHA2-128s retired at 3000 before it was renewed (next 3100) |
| R16 | lattice | t=3100: hash renewal into SLH-DSA-SHAKE/SHA3-512 at t=2500 | VALID | VALID | valid; attested times [100, 2500] |
| W1 | witness | 1 of 3 initial-step witness keys compromised at t=1200, before renewal | VALID | VALID | valid; attested times [100, 1500] |
| W2 | witness | 2 of 3 initial-step witness keys compromised at t=1200, before renewal | INVALID | INVALID | step 0: only 1 witness keys still uncompromised at 1500 |
| W3 | witness | 2 of 3 initial-step witness keys compromised at t=1800, after renewal | VALID | VALID | valid; attested times [100, 1500] |
| W4 | witness | a witness organization dissolved at t=600, key destroyed | VALID | VALID | valid; attested times [100, 1500] |
| W5 | witness | renewal-step witnesses rotate keys at t=1800; old keys kept | VALID | VALID | valid; attested times [100, 1500] |
| W6 | witness | same rotation; trust store keeps only current keys | INVALID | INVALID | step 1 (timestamp_renewal): only 0 trusted witness cosignatures |
| W7 | witness | 2 of 3 newest-step witness keys compromised at t=3050, not renewed | INVALID | INVALID | step 2: only 1 witness keys still uncompromised at 3100 |
| W8 | witness | Q-day forgery back-dated to t=50 with stolen keys; theft published | INVALID | INVALID | step 0: only 0 witness keys still uncompromised at 1400 |
| W9 | witness | same forgery; theft never published | VALID (limitation) | VALID | valid; attested times [50] |
| W10 | witness | one witness's cosignature repeated to fake a quorum | INVALID | INVALID | step 0 (initial): only 1 trusted witness cosignatures |

Evidence record sizes (JSON, bytes): {'initial': 19782, 'timestamp_renewal': 37451, 'hash_renewal': 37502, 'evidence_record_total': 94739, 'slh_timestamp_renewal': 63339, 'slh_initial': 63392, 'slh_shake_hash_renewal': 63397, 'slh_chain_total': 126792}.

Stamp time per log (median seconds; one checkpoint signature and 3 cosignatures): {'tsa-A/ML-DSA-44/sha256': 0.003, 'tsa-B/ML-DSA-87/sha256': 0.004, 'tsa-C/ML-DSA-87/sha3-512': 0.002, 'tsa-D/SLH-DSA-SHA2-128s/sha256': 2.135, 'tsa-E/SLH-DSA-SHAKE-128s/sha3-512': 5.927}.

**Pending:** ASN.1 (RFC 4998) encoding of the steps; real clocks instead of logical time.

