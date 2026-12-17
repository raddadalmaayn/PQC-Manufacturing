# RQ1: censorship by a Fabric BFT leader (bftchan, local_20261216)

Channel bftchan on four Fabric v3.1.4 orderers (SmartBFT, f = 1) built with the env-gated hook in poc/fabric/pqcm-censor-bft-v3.1.4.patch, enabled on bft1 only: as leader it leaves marked requests out of its batches and does not demote itself over them, as follower it does not forward them. Fresh test CA, Fabric's sample SmartBFT timeouts (forward 5 s, complain 20 s, view change 20 s, leader heartbeat 1 min), BatchTimeout 50 ms, leader rotation off. Client signs as a member of the test client organization; every 4th transaction carries the marker. Phases ran in order on one network.

A BroadcastResponse is a status and an info string with no signature; with several orderers the client's status is SUCCESS once a quorum (3 of 4) acknowledged, as in the Fabric gateway.

| Phase | Submitted to | Leader at start | Marked: acked / ordered | Marked ordering ms (min/median/max) | Unmarked ordered | Unmarked p50 ms | View changes | As predicted |
|---|---|---|---|---|---|---|---|---|
| L1-leader-only | leader (bft1) only | bft1 | 10/10 / 0/10 | none within 100 s | 30/30 | 133 | none | True |
| L2-all-orderers | all four orderers | bft1 | 10/10 / 10/10 | 21290/23165/25041 | 30/30 | 138 | view 1 -> bft2 | True |
| L3-dishonest-follower | all four orderers | bft2 | 10/10 / 10/10 | 40/125/217 | 30/30 | 136 | none | True |
| L4-follower-only | bft1 (dishonest follower) only | bft2 | 10/10 / 0/10 | none within 40 s | 30/30 | 5144 | none | True |

All phases as predicted: True. Every unmarked transaction ordered: True. Every marked transaction acknowledged SUCCESS: True.

