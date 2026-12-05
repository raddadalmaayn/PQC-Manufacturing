# Raft-leader censorship on the testbed: plan and record

**Status: run on 2026-12-04, then torn down.** Results:
`results/rq1_censor_latest.md` (raw probe output in `results/censor_20261204/`). Every marked transaction
was dropped exactly when a node with the hook led (runs A and B2), acknowledged SUCCESS throughout, and
every unmarked transaction was ordered. Deviations from the plan, recorded for honesty:
- D4 had the same orderer image only under the tag `latest`, so `docker run` pulled the `3.1.4` tag from
  Docker Hub; the digest equals D2's and D3's, and no new image layers are stored (same image ID). The
  extra tag was left in place.
- Phase B1's first attempt stopped after one transaction: right after D3/D4 were recreated, D2 still held a
  stale cluster connection and the forward failed (`SERVICE_UNAVAILABLE`, stream closed). It was re-run
  successfully; the failed attempt wrote no result file.
- Making D2 the leader for B2 took three forced elections (restarting our own `pqcm-orderer` containers).
- The client tool is `censorprobe/` in this folder (built inside the Fabric tree, see its header).

Goal: replace P1's `PENDING: Raft censorship` with a measurement. Question: can the Raft leader of a
Fabric channel keep a valid transaction out of the chain, and can the submitter prove it?

## What exists (2026-12-04, laptop only)

- Fabric v3.1.4 source at `~/fabric-v3.1.4` (shallow clone of the release tag, 124 MB, dependencies vendored).
- `pqcm-censor-v3.1.4.patch` (this folder): a 4-line hook in `orderer/consensus/etcdraft/chain.go`
  plus `pqcm_censor.go` and a unit test. The leader drops normal transactions whose payload contains a
  marker, **only** when `PQCM_CENSOR_CHANNEL` and `PQCM_CENSOR_MARKER` are both set, and only on that channel.
  Dropping returns before the block cutter and leaves the batch timer untouched (same path as Fabric's
  own eviction code). Unit test passes; Fabric's full `etcdraft` test suite passes with the hook in.
- Patched orderer binary, static, Go 1.27.4 (scratchpad; rebuild with the command below).

## Design: the ordering service alone, nothing existing touched

Orderers check only the submitter's signature against the channel's Writers policy; endorsements are
checked later by peers. So censorship by the leader can be measured with **no peers, no chaincode and no
change to `amchannel`**:

1. **New channel `censorchan`** whose three consenters are **new orderer containers** (`pqcm-orderer`)
   on D2, D3, D4, on ports 7060 (client + cluster), 7063 (admin), 9460 (operations); all checked free.
   They reuse each host's existing orderer MSP and TLS directories **read-only** (a consenter is
   identified per channel by host:port and certificate, so this does not conflict with `amchannel`),
   and write only to a new data directory `~/fabric-network/pqcm-orderer-data`.
   Image: the `hyperledger/fabric-orderer:3.1.4` already on each host, with the patched binary
   bind-mounted read-only over `/usr/local/bin/orderer`. Restart policy `no`.
2. **Genesis block** for `censorchan` made on the laptop with `configtxgen` built from the same source:
   etcdraft, BatchTimeout 50 ms, Application group with one peer org so its client identity can write.
   Only public certificates are needed for this step.
3. **Join**: `osnadmin channel join` against each `:7063`, run **on the lab hosts** with the existing
   orderer admin TLS client certificate, so no private key leaves the lab.
4. **Probe** (to write, Go, from the same source tree): on D1 or D2, signs N envelopes with an existing
   org client identity, 1 in 4 carrying the marker; broadcasts them to the orderers, records the
   Broadcast status of each, then reads the chain with Deliver and records which ones were ordered and when.
5. **Two runs**:
   - **A, every consenter patched**: a dishonest ordering service. Expected: marked transactions are
     acknowledged and never ordered; unmarked ones commit normally.
   - **B, one consenter patched**: a single dishonest node. Censorship should last only while that node
     leads. Move leadership by stopping and restarting `pqcm-orderer` containers (ours only), and record
     when marked transactions start committing.
   Both record what the submitter holds as evidence. A Broadcast response is not signed, so we expect it to
   be nothing a third party can verify (P1's K1/K2 rows).

## Rollback

`docker rm -f pqcm-orderer` on D2-D4 and `rm -rf ~/fabric-network/pqcm-orderer-data`. Nothing else is
created or changed: the existing orderers, peers, `amchannel`, chaincode containers and the lab show are
untouched, and no peer joins `censorchan`.

## What gets copied to the lab

Patched orderer binary (39 MB) and `censorchan` genesis block to D2-D4; probe binary to one host.

## Not covered by this plan: the Fabric arm of the operator matrix (O1-O5)

Most of those rows (edit, delete, roll back, hide) are attacks by an organization that runs a *peer*
and serves its readers, not by the orderer, and a split view needs a dishonest Deliver service. That needs
a separate design (a patched peer, or reader policies that query one vs. several organizations). Until
then, P1 can state the Fabric column of Table 9 as design properties, as it does now.

## Commands (reference)

```bash
cd ~/fabric-v3.1.4 && git apply ~/POC-Manfactuering/PQC-Manfacturing/poc/fabric/pqcm-censor-v3.1.4.patch   # fresh tree only
GOTOOLCHAIN=go1.27.4 GOFLAGS=-mod=vendor CGO_ENABLED=0 go build -trimpath -o orderer-pqcm ./cmd/orderer
GOTOOLCHAIN=go1.27.4 GOFLAGS=-mod=vendor go test ./orderer/consensus/etcdraft/ -run TestPQCMCensors
```
