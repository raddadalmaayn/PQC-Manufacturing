# Live Fabric anchoring (2026-12-04T14:04:55-0700)

live amchannel via peer0.org1.example.com on D1, blocks 191768..191787 (height 191788), fetched in 14.5 s

| | Check | Result | Detail |
|---|---|---|---|
| L1 | orderer signatures verify on all 20 signed blocks | pass | OrdererMSP (CN=orderer.example.com) |
| L2 | data hash matches the envelopes in all 20 blocks | pass |  |
| L3 | previous-hash links hold across the 20-block window | pass |  |
| L4 | our header hash of the newest block = Fabric's currentBlockHash | pass | 7b7e5615e61205b1 |
| L5 | our header hash of the block before = Fabric's previousBlockHash | pass | 8bb69fae60d52da8 |
| L6 | 1 anchor statement(s) admitted by the PQ log | pass |  |
| L7 | one anchor on block 191787 covers all 20 window blocks | pass | chain links and matches every anchor |
| L8 | one byte changed in block 191778: caught | pass | block 191779: previous_hash does not link |
