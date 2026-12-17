# BFT-leader censorship and the Fabric attack matrix: plan and record

Goal: answer the reviewer's request to measure, not argue, (1) whether a single malicious SmartBFT leader can drop
or indefinitely delay transactions, and how request forwarding and view changes handle it, and (2) the O1-O5
attacks against Fabric.

## Done on the laptop (2026-12-16)

- **Fabric attack matrix, in process** (`poc/rq1.py`, `run_fabric`): Fabric-format blocks (header DER, header and
  data hashes byte-exact with Fabric), ECDSA P-256 test orderer key, three reader policies. 7/7 rows as expected,
  including O5', a peer flagging a valid transaction invalid (validation flags are peer metadata, outside the
  orderer signature; Fabric's commit hash chains them, `core/ledger/kvledger/kv_ledger.go` addBlockCommitHash).
- **BFT censorship, four orderers on one host** (`bft/make_bft.sh local`, `bft/run_local.sh`,
  `results/rq1_bft_local_20261216.md`): fresh test CA, Fabric's sample SmartBFT timeouts, hook on bft1.
  Leader-only submission: censored for 100 s, no view change. Submission to all orderers: every marked
  transaction ordered 21.3-25.0 s after submission, one view change to bft2. Controls as predicted.
  Repeated 10 times on a freshly wiped network (`bft/repeat_local.sh`, `results/rq1_bft_local_repeat_20261216.md`):
  every repetition as predicted; marked transactions under the dishonest leader with submission to all orderers
  ordered 21.3-25.1 s after submission (median 23.2 s), 100/100.
- **Hook** (`pqcm-censor-bft-v3.1.4.patch`, applies to the vendored SmartBFT in a fresh v3.1.4 tree): marked
  requests are skipped in `Pool.NextRequests` (the leader fills its batch with the requests behind them) and get
  no forward/complain timers on the hooked node (`Pool.onRequestTO`). Recorded deviation: the first version only
  filtered finished batches. It (a) stalled honest requests queued behind ten marked ones, and (b) let SmartBFT's
  own check demote the hooked leader when its complain timer fired, which ended censorship through a heartbeat
  timeout 60 s later. Both runs were discarded; only the corrected hook's runs are reported. Unit tests:
  `go test ./vendor/github.com/hyperledger-labs/SmartBFT/internal/bft/ -run TestPQCM`.

## Next lab visit

Read-only checks first; nothing existing is touched. Every container we create is named `pqcm-*`, restart
policy `no`, removed afterwards.

### 1. BFT run on the testbed (replaces P1's `PENDING: repeat on the testbed`)

1. Check that ports 7060 (client + cluster), 7063 (admin) and 9460 (operations) are free on D1-D4
   (`ss -ltn`). If one is taken, regenerate with other ports.
2. On the laptop: `poc/fabric/bft/make_bft.sh BIN_DIR` (reads `poc/lab.env`) writes `data/bft-test/` with a
   fresh test CA, the genesis block of `bftchan` and one bundle per desktop (that node's MSP and TLS only).
3. Copy `bundle-Di/` and the patched orderer binary (`orderer-pqcm-bft`, about 39 MB) to `~/pqcm-bft/` on Di.
4. On each Di: `docker run -d --name pqcm-bft --restart no --network host` with the `hyperledger/fabric-orderer:3.1.4`
   image already on the host, the binary bind-mounted read-only over `/usr/local/bin/orderer`, `~/pqcm-bft`
   mounted, and the environment of `bft/run_local.sh` with port 7060, admin 7063, operations 9460, ledger in
   `~/pqcm-bft/ledger`. `PQCM_CENSOR_MARKER=PQCM-CENSOR-ME` on D1 only (bft1, leader of view 0).
5. Join: `osnadmin channel join` against each Di:7063 with the test orderer org's Admin TLS client certificate.
6. Probe from D2 (`pqcm-censorprobe`, built with `-broadcast` accepting a list), same four phases as the local
   run: L1 leader only (`-wait 100s`), L2 all four (`-wait 150s`), L3 all four after the view change,
   L4 D1 only. Copy the result files and the orderer logs back; `poc/bft_report.py --leaders`, then the report.
7. Teardown: `docker rm -f pqcm-bft` and `rm -rf ~/pqcm-bft` on D1-D4; `rm -rf data/bft-test` on the laptop
   (the test CA's keys go with it).

### 2. Fabric attacks on real blocks (replaces P1's `PENDING: confirmation with a tampered peer`)

Optional, only if time remains: one test peer (`pqcm-peer`, the test client organization's peer0 from the same
fresh CA) on D2, joined to `bftchan` with the genesis block, so its blocks carry real validation flags and a
commit hash. After the BFT runs, fetch the chain from it and from an orderer, apply O1-O5' to copies of the
fetched bytes, and run the three reader checks on real, BFT-signed blocks. Still to write before the visit:
the checker (`poc/fabric_tamper.py`), which needs `fabric_block.py` to verify BFT signatures (a BFT block's
signatures name the consenter by ID; the certificate comes from the channel config's consenter mapping).

## Not covered

- A fork signed by a quorum of BFT orderers (O4 under BFT needs more than a third of them to sign twice).
- Leader rotation (off by default; configtxgen forces it off) and other timeout settings.
