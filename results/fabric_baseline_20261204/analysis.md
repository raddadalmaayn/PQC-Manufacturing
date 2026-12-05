# Benchmark analysis

Derived solely from `txs.jsonl`. No summary file was read.

## Per-condition summary (median across runs)

| Cond | Runs | n | Committed | Errors | Mean ms | P50 ms | P95 ms | P99 ms | Endorse ms | Order+Commit ms | Steady TPS |
|---|---|---|---|---|---|---|---|---|---|---|---|
| C | 1 | 500 | 500 | 0 | 511.1 | 488.2 | 732.7 | 1111.2 | 139.2 | 335.6 | 1.96 |

## Per-run spread

| Cond | P50 min | P50 max | P50 spread | TPS min | TPS max | TPS spread | Invariant all runs |
|---|---|---|---|---|---|---|---|
| C | 488.2 | 488.2 | 0.0 | 1.96 | 1.96 | 0.00 | OK |

## Failure breakdown by class

No failures recorded in any condition.

## Zero-event upper bounds (95%)

| Cond | n | Class | Rule-of-three upper | Wilson upper |
|---|---|---|---|---|
| C | 500 | MVCC_READ_CONFLICT | 0.6000% | 0.7625% |
| C | 500 | PHANTOM_READ_CONFLICT | 0.6000% | 0.7625% |
| C | 500 | ENDORSEMENT_POLICY_FAILURE | 0.6000% | 0.7625% |
| C | 500 | CHAINCODE_REJECT | 0.6000% | 0.7625% |
| C | 500 | ENDORSE_MISMATCH | 0.6000% | 0.7625% |
| C | 500 | GATEWAY_DEADLINE | 0.6000% | 0.7625% |
| C | 500 | GATEWAY_UNAVAILABLE | 0.6000% | 0.7625% |
| C | 500 | ORDERER_UNAVAILABLE | 0.6000% | 0.7625% |
| C | 500 | COMMIT_TIMEOUT | 0.6000% | 0.7625% |
| C | 500 | OTHER | 0.6000% | 0.7625% |

## Per-run detail

| Cond | Run | Submitted | Committed | Mean | P50 | P95 | P99 | Min | Max | Steady TPS |
|---|---|---|---|---|---|---|---|---|---|---|
| C | 1 | 500 | 500 | 511.1 | 488.2 | 732.7 | 1111.2 | 323.0 | 1731.1 | 1.96 |