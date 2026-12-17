# PQC-Manufacturing

Code and data for the article *Comparing Signed Databases, Transparency Logs and Blockchain for Post-Quantum
Manufacturing Provenance* (submitted to *Electronics*, MDPI, 2026).

Contact: Raddad Almaayn

The study compares four architectures for additive-manufacturing provenance under one threat model and one set
of admission rules, before and after a quantum adversary can forge classical signatures: post-quantum-signed
database rows, a hash-chained ledger database, a witnessed post-quantum transparency log, and Hyperledger Fabric.
The repository also contains the code and results of a companion study on evidence renewal across algorithm
retirements (`poc/renewal.py`, `poc/audit.py`, `paper/p2/gen_tables.py`).

## Quick start

```bash
./run.sh            # Merkle tests, demo, RQ1 arms, anchoring, renewal, benchmarks, audit
./run.sh --quick    # same, short benchmark
```

The first run creates `.venv` and installs `cryptography>=50` (ML-KEM, ML-DSA and HPKE come with its wheels).
The Go checks and the SLH-DSA renewal scenarios need the Go 1.27 toolchain (`GOTOOLCHAIN=go1.27.4`). The RQ2
replay needs the NIST AMMT subset (`poc/get_nist_data.sh`, about 1.6 GB from data.nist.gov).

## Reproducing the paper's tables and figures

```bash
python3 paper/p1/gen_tables.py     # writes paper/p1/tables/*.tex and redraws paper/p1/figures/*.pdf (needs matplotlib)
```

Every number in the paper comes from these generated files; none is typed by hand. The generators read only the
result files listed below.

| Item in the paper | Result file (under `results/`) | Produced by |
|---|---|---|
| Operator and Fabric attacks, censorship, impact, rating profiles; history checks and Figure 2 | `rq1_latest.json`; timings: medians in `rq1_repeat_20261216.json` (30 runs, raw: `rq1_repeat_20261216/`) | `poc/rq1.py`, `poc/repeat_rq1.py` |
| Raft-leader censorship | `rq1_censor_latest.json` (raw: `censor_20261204/`) | `poc/fabric/censorprobe`, `poc/censor_report.py` |
| BFT-leader censorship | `rq1_bft_local_repeat_20261216.json` (10 repetitions, raw: `bft_local_repeat_20261216/`); first single run: `rq1_bft_local_20261216.json` | `poc/fabric/bft/`, `poc/fabric/censorprobe`, `poc/bft_report.py` |
| Signatures | `bench_latest.json` | `poc/bench.py` |
| Distributed log | `rq1_net_latest.json` (raw: `net_20261203/`) | `poc/net_bench.py`, `poc/net_report.py` |
| Figure 3 (latency breakdown) | `rq1_net_tls_latest.json`, `fabric_baseline_20261204/`; single host: `am_unified/phase12-20260812T032452Z/bt50ms/seq/analysis.json` | `poc/net_tls_report.py`; the am-unified harness |
| TLS key exchange on the wire | `optionb_tls_latest.json` | `poc/tls_groups.py` |
| Section 5.5 (classically signed records, anchoring) | `demo_latest.json`, `anchor_latest.json`, `anchor_live_latest.json` | `poc/demo.py`, `poc/anchor.py`, `poc/anchor_live.py` |
| Sections 5.6-5.7 (TLS overhead, Go interoperability, Go client) | `rq1_net_tls_latest.json`, `go_interop_latest.json`, `optionb_tls_goclient_latest.json` | `poc/net_tls_report.py`, `poc/go_interop.py`, `poc/go/cmd/tlsgroup` |
| Guarantees before and after Q-day | Summary of the rows above | |

`results/am_unified/` holds the Fabric result files of our earlier study
([raddadalmaayn/am-unified](https://github.com/raddadalmaayn/am-unified)) that Figure 3 uses: the published
four-organization LAN runs (phase 3) and the single-host runs (phase 12).

## Layout

```
poc/                 all experiments (Python), see the docstring at the top of each file
poc/go/              Go 1.27 checks: interoperability, SLH-DSA helper, TLS group probe
poc/fabric/          Fabric v3.1.4 orderer patch, censorship probe and the record of the censorship run
results/             every result file behind the papers (JSON and Markdown)
bundles/             real Ender-3 print bundles, copied from raddadalmaayn/am-bridge
paper/p1, paper/p2   table and figure generators for the two papers
RQ3_MAPPING.md       control mapping of the companion study
```

## Testbed experiments

The distributed log, the TLS captures, live anchoring and the Raft-censorship run used a four-organization
Hyperledger Fabric testbed (four desktops on one LAN). The scripts take the machines' addresses, the SSH user and
key from `poc/lab.env`, which is not committed; copy `poc/lab.env.example` and fill it in. The orderer patches and
the step-by-step records of the censorship runs are in `poc/fabric/` (`PLAN.md` for Raft, `PLAN_BFT.md` for BFT).
The BFT run needs no testbed: `poc/fabric/bft/make_bft.sh BIN_DIR local` and `run_local.sh` start four orderers
on one machine with a fresh test certificate authority.

## Redaction

Internal laboratory network addresses and operator home directories are replaced by role labels (D1-D4, laptop)
and `~` in the published result files. No measured value, count or identifier was altered; the paper's tables and
figures regenerate unchanged from the redacted files.

## License

Code: MIT (`LICENSE`). Result files in `results/`: CC BY 4.0 (`LICENSE-DATA`). The files in `bundles/` keep the
MIT license of the am-bridge repository.
