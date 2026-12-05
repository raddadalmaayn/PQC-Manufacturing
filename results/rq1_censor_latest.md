# RQ1: censorship by a Fabric Raft leader (censorchan, testbed)

Channel censorchan on three pqcm-orderer containers (D2, D3, D4; Fabric v3.1.4 orderer with the env-gated hook in poc/fabric/), BatchTimeout 50 ms; client on D2 as Org2 User1 broadcasting to D2's orderer; every 4th transaction carries the marker. Torn down after the run.

A BroadcastResponse is a status and an info string with no signature, so the SUCCESS a censored submitter receives is not evidence a third party can verify.

| Phase | Hook on | Leader | Marked: acked / ordered | Unmarked: ordered | Ordering p50 (ms) | Blocks |
|---|---|---|---|---|---|---|
| A-all-patched-leader-D4 | D2, D3, D4 | D4 | 50/50 / 0/50 | 150/150 | 278.4 | 66 |
| B1-honest-leader-D4 | D2 | D4 | 25/25 / 25/25 | 75/75 | 317.9 | 37 |
| B2-patched-leader-D2 | D2 | D2 | 25/25 / 0/25 | 75/75 | 250.5 | 31 |
| B3-honest-leader-D3 | D2 | D3 | 25/25 / 25/25 | 75/75 | 322.9 | 40 |

Censored exactly when a hooked node led: True. Every marked transaction acknowledged SUCCESS: True. Every unmarked transaction ordered: True.

