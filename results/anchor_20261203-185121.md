# Fabric anchoring in the PQ log (offline part of RQ1)

Part A uses real blocks; Part B header hashes use Fabric's exact format over synthetic block data. Cost is computed from the measured entry size, not measured over a year. Compact = statement + hybrid signature, signer key by reference.

| | Check | Expected | Observed | Detail |
|---|---|---|---|---|
| A1 | am-unified/mychannel block 8: orderer signature verifies, anchored, re-verified | ACCEPT | ACCEPT | 04d1d0de84a287f2 |
| A2 | am-unified/mychannel-50ms block 23215: orderer signature verifies, anchored, re-verified | ACCEPT | ACCEPT | 459eaffb23c8d08f |
| A3 | am-unified/mychannel-restored block 24971: orderer signature verifies, anchored, re-verified | ACCEPT | ACCEPT | f12cd93cfe3cbb2f |
| A4 | am-unified/amchannel-genesis block 0: genesis (unsigned), anchored, re-verified | ACCEPT | ACCEPT | 926304074014efe6 |
| A5 | rg/rgchannel block 150: orderer signature verifies, anchored, re-verified | ACCEPT | ACCEPT | a445672c226258fc |
| A6 | am-unified/mychannel: one byte changed inside the anchored block | REJECT | REJECT | block 8: header hash differs from its PQ anchor |
| B1 | honest chain of 230 blocks vs anchors every 50 | ACCEPT | ACCEPT | covered up to block 199 |
| B2 | Q-day rewrite of block 120, all later blocks re-linked | DETECTED | DETECTED | block 149: header hash differs from its PQ anchor |
| B3 | Q-day rewrite of block 190, all later blocks re-linked | DETECTED | DETECTED | block 199: header hash differs from its PQ anchor |
| B4 | Q-day rewrite of block 5, all later blocks re-linked | DETECTED | DETECTED | block 49: header hash differs from its PQ anchor |
| B5 | rewrite of block 215, after the last anchor (199) | MISSED | MISSED | exposure window = one anchoring interval |
| B6 | another org anchors a different block 149 (fork) | RECORDED | RECORDED | anchored; FORK EVIDENCE: conflicts with an earlier anchor for this block |
| B7 | anchor whose header_hash does not match its fields | REJECT | REJECT |  |
| B8 | agent anchors an older block than its last anchor | REJECT | REJECT |  |
| B9 | unenrolled agent submits an anchor | REJECT | REJECT |  |

Anchor entry: 11126 B as JSON/hex in this PoC; about 3716 B compact.

| Interval | Anchors per year | MB per year (PoC JSON) | MB per year (compact) |
|---|---:|---:|---:|
| every 10 s | 3,153,600 | 35087.0 | 11718.8 |
| every minute | 525,600 | 5847.8 | 1953.1 |
| every 10 min | 52,560 | 584.8 | 195.3 |
| every hour | 8,760 | 97.5 | 32.6 |

One anchor covers every earlier block through the previous_hash chain, so the interval sets the exposure window (B5), not the coverage.

