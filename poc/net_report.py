"""Summarize the distributed PQ-log benchmark (RQ1 step 2) next to the
Electronics paper's four-org Fabric figures.

Run:  python3 poc/net_report.py DIR_WITH_b*_*.json
Writes results/rq1_net_<stamp>.{json,md} and rq1_net_latest.{json,md}.
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

from common import RESULTS

# Electronics 2026, 15(21), 5086: run-range note under the write-latency table
# (four-org LAN testbed, BatchTimeout 50 ms, MaxMessageCount 10, closed loop).
FABRIC = {
    "seq_job":    {"op": "bridge write (atomic provenance + reputation)", "p50": "402.7–413.3", "tps": "2.24–2.30"},
    "seq_rating": {"op": "reputation write", "p50": "411.2–423.0", "tps": "2.25–2.28"},
    "provenance": {"op": "provenance write", "p50": "401.6–421.9", "tps": "2.28–2.34"},
}
SOURCE = "Electronics 2026, 15(21), 5086, write-latency table, run ranges (four-org LAN testbed)"


def rng(vals, fmt="{:.1f}"):
    vals = [v for v in vals if v is not None]
    if not vals:
        return "n/a"
    lo, hi = min(vals), max(vals)
    return fmt.format(lo) if abs(hi - lo) < 1e-9 else f"{fmt.format(lo)}–{fmt.format(hi)}"


def main() -> int:
    d = Path(sys.argv[1])
    files = sorted(d.glob("b*_*.json"))
    configs = []
    for f in files:
        r = json.loads(f.read_text())
        runs = r["runs"]
        configs.append({
            "file": f.name, "tag": r["tag"], "workload": runs[0]["workload"], "c": runs[0]["c"],
            "batch_ms": r["log_stats"]["batch_ms"], "runs": len(runs),
            "n_per_run": runs[0]["n"], "ok": sum(x["ok"] for x in runs), "errors": sum(x["errors"] for x in runs),
            "commit_p50": [x["commit_ms"]["p50"] for x in runs], "commit_p95": [x["commit_ms"]["p95"] for x in runs],
            "commit_mean": [x["commit_ms"]["mean"] for x in runs], "admit_p50": [x["admit_ms"]["p50"] for x in runs],
            "sign_p50": [x["sign_ms"]["p50"] for x in runs], "throughput": [x["throughput_ops_s"] for x in runs],
            "witness_round_ms_median": r["log_stats"]["witness_round_ms_median"],
            "witness_round_ms_p95": r["log_stats"]["witness_round_ms_p95"],
            "log_size": r["log_stats"]["size"], "checkpoints": r["log_stats"]["checkpoints"],
            "refusals": r["log_stats"]["refusals"], "generated": r["generated"],
            "client_host": r["client_host"], "cpu": r["environment"]["cpu"],
        })
    names = {"seq_job": "sequential print jobs", "seq_rating": "sequential ratings", "concurrent": "concurrent print jobs"}
    L = [f"# RQ1 step 2: distributed witnessed PQ log on the four-org LAN testbed ({time.strftime('%Y-%m-%d')})", "",
         "Log operator on D2 (supplier), witnesses on D1, D3, D4 (quorum 2 of 3, ML-DSA-44), benchmark client on D1. "
         "Python 3.12 services, cryptography 51; HTTP/1.1 keep-alive on the LAN, no TLS (integrity comes from the "
         "signatures; confidentiality is not provided). Job contents are SYNTHETIC except the design hash and assessment, "
         "which come from a real Ender-3 bundle.", "",
         "**Commit** = the device or customer signs the statement (Ed25519+ML-DSA-65), the log admits it and returns a signed "
         "receipt, a checkpoint covering it gets at least 2 witness cosignatures, and the client verifies the log "
         "signature, two fresh cosignatures and the inclusion proof. **Admit** = up to the signed receipt.", "",
         "| Workload | Batch window | Runs × n | OK / errors | Commit p50 (ms) | Commit p95 (ms) | Admit p50 (ms) | Throughput (ops/s) |",
         "|---|---:|---|---|---:|---:|---:|---:|"]
    for c in configs:
        L.append(f"| {names[c['workload']]}{' (c=' + str(c['c']) + ')' if c['workload'] == 'concurrent' else ''} | "
                 f"{c['batch_ms']} ms | {c['runs']} × {c['n_per_run']} | {c['ok']} / {c['errors']} | {rng(c['commit_p50'])} | "
                 f"{rng(c['commit_p95'])} | {rng(c['admit_p50'])} | {rng(c['throughput'], '{:.2f}')} |")
    L += ["", "Ranges are across runs. Witness round (log sends a checkpoint to 3 witnesses in parallel, until all reply): " +
          "; ".join(f"{c['batch_ms']} ms batch, {names[c['workload']]}: median {c['witness_round_ms_median']} ms, "
                    f"p95 {c['witness_round_ms_p95']} ms" for c in configs) + ".", "",
          "## Next to the published Fabric figures (same four desktops, same 50 ms batch timeout)", "",
          "| Operation | Fabric four-org, P50 (ms) | Fabric, closed-loop TPS | Witnessed PQ log, commit P50 (ms) | PQ log, closed-loop ops/s |",
          "|---|---:|---:|---:|---:|"]
    for wl in ("seq_job", "seq_rating"):
        c = next((x for x in configs if x["workload"] == wl and x["batch_ms"] == 50), None)
        if c:
            f = FABRIC[wl]
            L.append(f"| {f['op']} vs. log {names[wl][11:-1]} | {f['p50']} | {f['tps']} | {rng(c['commit_p50'])} | "
                     f"{rng(c['throughput'], '{:.2f}')} |")
    L += ["", f"Fabric source: {SOURCE}. Those runs predate this one (2026); Fabric was not re-run today.", "",
          "**Read this comparison with its caveats.** The two systems do not give the same guarantee: Fabric *prevents* "
          "writes the endorsement policy rejects (multi-organization endorsement, Raft ordering, validation at every "
          "peer); the witnessed log *detects* rewriting and forks after the fact and makes forks provable "
          "(results/rq1_latest.md). The log here is a single Python process; Fabric is Go, with mutual TLS. The latency "
          "gap therefore measures what consensus and endorsement cost on this LAN, not that one implementation is better.", ""]
    stamp = time.strftime("%Y%m%d-%H%M%S")
    RESULTS.mkdir(exist_ok=True)
    for name in (f"rq1_net_{stamp}", "rq1_net_latest"):
        (RESULTS / f"{name}.json").write_text(json.dumps({"configs": configs, "fabric_reference": FABRIC,
                                                          "fabric_source": SOURCE}, indent=1))
        (RESULTS / f"{name}.md").write_text("\n".join(L) + "\n")
    print("\n".join(L))
    return 0


if __name__ == "__main__":
    sys.exit(main())
