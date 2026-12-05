# RQ1 step 2: distributed witnessed PQ log on the four-org LAN testbed (2026-12-03)

Log operator on D2 (supplier), witnesses on D1, D3, D4 (quorum 2 of 3, ML-DSA-44), benchmark client on D1. Python 3.12 services, cryptography 51; HTTP/1.1 keep-alive on the LAN, no TLS (integrity comes from the signatures; confidentiality is not provided). Job contents are SYNTHETIC except the design hash and assessment, which come from a real Ender-3 bundle.

**Commit** = the device or customer signs the statement (Ed25519+ML-DSA-65), the log admits it and returns a signed receipt, a checkpoint covering it gets at least 2 witness cosignatures, and the client verifies the log signature, two fresh cosignatures and the inclusion proof. **Admit** = up to the signed receipt.

| Workload | Batch window | Runs × n | OK / errors | Commit p50 (ms) | Commit p95 (ms) | Admit p50 (ms) | Throughput (ops/s) |
|---|---:|---|---|---:|---:|---:|---:|
| concurrent print jobs (c=20) | 50 ms | 3 × 2000 | 6000 / 0 | 107.9–108.3 | 153.6–161.7 | 32.7–33.8 | 183.56–186.76 |
| sequential print jobs | 50 ms | 3 × 500 | 1500 / 0 | 64.0–64.2 | 67.3–67.6 | 6.5–6.6 | 15.64–15.65 |
| sequential ratings | 50 ms | 1 × 500 | 500 / 0 | 64.4 | 67.8 | 6.9 | 15.55 |

Ranges are across runs. Witness round (log sends a checkpoint to 3 witnesses in parallel, until all reply): 50 ms batch, concurrent print jobs: median 4.165 ms, p95 5.797 ms; 50 ms batch, sequential print jobs: median 4.087 ms, p95 5.503 ms; 50 ms batch, sequential ratings: median 4.088 ms, p95 5.51 ms.

## Next to the published Fabric figures (same four desktops, same 50 ms batch timeout)

| Operation | Fabric four-org, P50 (ms) | Fabric, closed-loop TPS | Witnessed PQ log, commit P50 (ms) | PQ log, closed-loop ops/s |
|---|---:|---:|---:|---:|
| bridge write (atomic provenance + reputation) vs. log print job | 402.7–413.3 | 2.24–2.30 | 64.0–64.2 | 15.64–15.65 |
| reputation write vs. log rating | 411.2–423.0 | 2.25–2.28 | 64.4 | 15.55 |

Fabric source: Electronics 2026, 15(21), 5086, write-latency table, run ranges (four-org LAN testbed). Those runs predate this one (2026); Fabric was not re-run today.

**Read this comparison with its caveats.** The two systems do not give the same guarantee: Fabric *prevents* writes the endorsement policy rejects (multi-organization endorsement, Raft ordering, validation at every peer); the witnessed log *detects* rewriting and forks after the fact and makes forks provable (results/rq1_latest.md). The log here is a single Python process; Fabric is Go, with mutual TLS. The latency gap therefore measures what consensus and endorsement cost on this LAN, not that one implementation is better.

