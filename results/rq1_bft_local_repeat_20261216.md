# RQ1: censorship by a Fabric BFT leader, 10 repetitions (local_repeat_20261216)

Channel bftchan on four Fabric v3.1.4 orderers (SmartBFT, f = 1) built with the env-gated hook in poc/fabric/pqcm-censor-bft-v3.1.4.patch, enabled on bft1 only: as leader it leaves marked requests out of its batches and does not demote itself over them, as follower it does not forward them. Fresh test CA, Fabric's sample SmartBFT timeouts (forward 5 s, complain 20 s, view change 20 s, leader heartbeat 1 min), BatchTimeout 50 ms, leader rotation off. Client signs as a member of the test client organization; every 4th transaction carries the marker. Phases ran in order on one network.
 Each repetition starts from a wiped network.

| Phase | Submitted to | As predicted | Marked acked / ordered | Marked ordering ms (min/median/max) | Unmarked ordered | Unmarked p50 ms (range of reps) | Reps with view change |
|---|---|---|---|---|---|---|---|
| L1-leader-only | leader (bft1) only | 10/10 | 100/100 / 0/100 | none | 300/300 | 119-141 | 0 |
| L2-all-orderers | all four orderers | 10/10 | 100/100 / 100/100 | 21340/23201/25077 | 300/300 | 111-143 | 10 |
| L3-dishonest-follower | all four orderers | 10/10 | 100/100 / 100/100 | 16/129/401 | 300/300 | 114-163 | 0 |
| L4-follower-only | bft1 (dishonest follower) only | 10/10 | 100/100 / 0/100 | none | 300/300 | 5116-5134 | 0 |

All repetitions as predicted: True. L2: the earliest-submitted marked transaction was ordered after 25023-25077 ms (one forward plus one complain timeout); all marked transactions of a repetition landed in one block in 10/10 repetitions.

