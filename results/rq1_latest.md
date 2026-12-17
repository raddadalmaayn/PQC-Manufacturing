# RQ1 in-process results (2026-12-16T22:43:56-0700)

13th Gen Intel(R) Core(TM) i7-13700H; Python 3.12.3; cryptography 51.0.0. Ratings and the impact stream are SYNTHETIC. Jobs are real Ender-3 bundles re-attested under fresh PQ keys. Time is logical. Laptop, single process, no network.

**Functional equivalence:** 26 probes (valid entries, unenrolled device, self-rating, replay, Ed25519-only signer, hybrid forgery, edited entry) give identical verdicts in every arm, all invalid probes refused: **True**.

## Dishonest operator vs. stored history

*kept* = reader that read the history earlier and kept the digest/checkpoint; *new* = reader arriving later with nothing.

| | Attack | signed-db | ledger-db kept | ledger-db new | ledger-db anchored | log kept | log new |
|---|---|---|---|---|---|---|---|
| O0 | honest operator (control) | ACCEPTED | ACCEPTED | ACCEPTED | ACCEPTED | ACCEPTED | ACCEPTED |
| O1 | edit a stored negative rating (signature left as is) | DETECTED | DETECTED | DETECTED | DETECTED | DETECTED | DETECTED |
| O2 | delete a negative rating read earlier; re-sign | UNDETECTED (q=0.6809) | DETECTED | UNDETECTED (q=0.6809) | DETECTED | DETECTED | DETECTED |
| O3 | roll back to an earlier state (drops 2 negative ratings) | UNDETECTED (q=0.6714) | DETECTED | UNDETECTED (q=0.6714) | DETECTED | DETECTED | DETECTED |
| O4 | split view: a second reader gets a fork without the newest negative | UNDETECTED (q=0.7055) | UNDETECTED (q=0.7055) | UNDETECTED (q=0.7055) | PROVEN | PROVEN | PROVEN |
| O5 | hide a negative rating when serving; honest digest/checkpoint kept | UNDETECTED (q=0.6851) | DETECTED | DETECTED | DETECTED | DETECTED | DETECTED |

q = the operator's quality score a reader believes after an undetected attack; honest value 0.6439.

Log readers require witness cosignatures no older than 50 time units. That freshness rule is what stops a *new* reader from accepting an old, authentic checkpoint (O3); a ledger-database digest has no equivalent, because the operator can sign a fresh digest for any view.

## Fabric under the same attacks

Fabric-format blocks (DER header, SHA-256 header and data hashes), one transaction per block, ECDSA P-256 test orderer key; attacker = the rated supplier's peer, plus an equivocating orderer for O4; anchors = PQ-log anchors of the header hashes at heights 18 and 20.

| | Attack | fabric one peer | fabric two orgs | fabric anchored |
|---|---|---|---|---|
| O0 | honest operator (control) | ACCEPTED | ACCEPTED | ACCEPTED |
| O1 | edit a stored negative rating (signature left as is) | DETECTED | DETECTED | DETECTED |
| O2 | delete a negative rating read earlier; re-sign | DETECTED | DETECTED | DETECTED |
| O3 | roll back to an earlier state (drops 2 negative ratings) | UNDETECTED (q=0.6714) | DETECTED | DETECTED |
| O4 | split view: a second reader gets a fork without the newest negative | UNDETECTED (q=0.7055) | PROVEN | DETECTED |
| O5 | hide a negative rating when serving; honest digest/checkpoint kept | DETECTED | DETECTED | DETECTED |
| O5f | hide a negative rating by flagging its transaction invalid (peer metadata, not orderer-signed) | UNDETECTED (q=0.6851) | DETECTED | UNDETECTED (q=0.6851) |

## Censorship at submission

| | Case | signed-db | ledger-db | log | log+receipts | multi-log |
|---|---|---|---|---|---|---|
| K0 | honest inclusion before the deadline (control) | n/a | n/a | n/a | CLEARED | COUNTED |
| K1 | operator refuses the negative rating outright | UNPROVABLE | UNPROVABLE | UNPROVABLE | UNPROVABLE | COUNTED |
| K2 | operator issues a receipt, then drops the rating | UNPROVABLE | UNPROVABLE | UNPROVABLE | PROVEN | COUNTED |
| K3 | operator includes the rating after the deadline | UNPROVABLE | UNPROVABLE | UNPROVABLE | PROVEN | COUNTED |

Dropping the negative rating R6 moves the operator's quality from 0.6439 to 0.6851. Multi-log assumes at least one honest operator and a policy that counts a rating admitted by any log. The UNPROVABLE cells for the first three arms hold by construction: those arms give the submitter nothing signed, so there is nothing to show anyone.

**Pending (testbed):** Fabric BFT channel with a censoring leader (testbed); tampered Fabric peer on a test channel (testbed); gRPC TLS packet capture (Option B); networked log and witnesses on the four-org LAN testbed.

## What censorship does to reputation (Beta(7,3), SYNTHETIC, n=400, seed 20261203)

All scores and changes are Beta means on the 0–1 reputation scale. Honest score 0.6825; illustrative gate 0.75 (honest passes: False).

| Operator drops ratings below | Share dropped | Score | Inflation | Passes gate |
|---:|---:|---:|---:|---|
| 0.4 | 4.0% | 0.6962 | +0.0137 | False |
| 0.5 | 11.5% | 0.7165 | +0.0340 | False |
| 0.6 | 26.8% | 0.7489 | +0.0664 | False |
| 0.7 | 50.5% | 0.794 | +0.1115 | True |

Delaying negatives by 25 ratings: max +0.0116, mean +0.0034 (after the first 100 ratings); Delaying negatives by 100 ratings: max +0.0331, mean +0.0128 (after the first 100 ratings).

Formula vs. replay of a signed, censored log: 0.735203 vs. 0.735203 (match: True).

## Cost of history checks (hash-only; signature checks are identical in every arm)

| Entries | Extend a held view: ledger (≥ B, ms) | log (B, ms) | Prove one entry: ledger (≥ B, ms) | log (B, ms) |
|---:|---:|---:|---:|---:|
| 1,000 | 16,000 B, 0.3224 ms | 288 B, 0.0074 ms | 21,376 B, 0.4138 ms | 320 B, 0.0063 ms |
| 10,000 | 160,000 B, 3.3181 ms | 384 B, 0.0091 ms | 213,376 B, 4.4217 ms | 448 B, 0.0088 ms |
| 100,000 | 1,600,000 B, 33.0378 ms | 448 B, 0.0105 ms | 2,133,376 B, 42.1371 ms | 544 B, 0.0104 ms |

Ledger byte counts are lower bounds (entry hashes only; a real reader fetches the rows).
