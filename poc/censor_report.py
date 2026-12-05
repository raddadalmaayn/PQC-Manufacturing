"""RQ1: censorship by a Fabric Raft leader, from the censorchan runs on the testbed (poc/fabric/PLAN.md).

Reads the pqcm-censorprobe outputs in one directory and writes results/rq1_censor_latest.{json,md}.
Which nodes ran with the hook is a property of the run, recorded in RUNS below; the leader of each
phase was read from the orderers' consensus_etcdraft_is_leader metric before the phase and is part
of the phase label.

Run:  python3 poc/censor_report.py results/censor_20261204
"""
from __future__ import annotations

import json
import statistics
import sys
import time
from pathlib import Path

from common import RESULTS

# phase label -> (run, nodes running the hook, leader during the phase)
RUNS = {
    "A-all-patched-leader-D4": ("A", ["D2", "D3", "D4"], "D4"),
    "B1-honest-leader-D4": ("B", ["D2"], "D4"),
    "B2-patched-leader-D2": ("B", ["D2"], "D2"),
    "B3-honest-leader-D3": ("B", ["D2"], "D3"),
}


def med(xs):
    return round(statistics.median(xs), 1) if xs else None


def main() -> int:
    d = Path(sys.argv[1])
    phases = []
    for f in sorted(d.glob("*.json")):
        p = json.loads(f.read_text())
        run, hooked, leader = RUNS[p["phase"]]
        tx = p["transactions"]
        mk = [t for t in tx if t["marked"]]
        um = [t for t in tx if not t["marked"]]
        phases.append({
            "phase": p["phase"], "run": run, "hook_on": hooked, "leader": leader, "leader_hooked": leader in hooked,
            "marked": {"submitted": len(mk), "acked_success": sum(t["broadcast_status"] == "SUCCESS" for t in mk),
                       "ordered": sum(t["ordered"] for t in mk)},
            "unmarked": {"submitted": len(um), "acked_success": sum(t["broadcast_status"] == "SUCCESS" for t in um),
                         "ordered": sum(t["ordered"] for t in um)},
            "ack_ms_median": {"marked": med([t["ack_ms"] for t in mk]), "unmarked": med([t["ack_ms"] for t in um])},
            "ordered_ms_median": med([t["ordered_ms"] for t in tx if t["ordered"]]),
            "blocks_seen": p["blocks_seen"], "started": p["started"], "wait_s": p["wait_s"],
        })
    # the property under test: marked transactions vanish exactly when a hooked node leads
    expected = all((ph["marked"]["ordered"] == 0) == ph["leader_hooked"] for ph in phases)
    all_acked = all(ph["marked"]["acked_success"] == ph["marked"]["submitted"] for ph in phases)
    unmarked_ok = all(ph["unmarked"]["ordered"] == ph["unmarked"]["submitted"] for ph in phases)
    out = {"generated": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "source_dir": str(d), "phases": phases,
           "censored_iff_hooked_leader": expected, "every_marked_tx_acknowledged_success": all_acked,
           "every_unmarked_tx_ordered": unmarked_ok,
           "setup": "Channel censorchan on three pqcm-orderer containers (D2, D3, D4; Fabric v3.1.4 orderer with the "
                    "env-gated hook in poc/fabric/), BatchTimeout 50 ms; client on D2 as Org2 User1 broadcasting "
                    "to D2's orderer; every 4th transaction carries the marker. Torn down after the run.",
           "notes": "A BroadcastResponse is a status and an info string with no signature, so the SUCCESS a "
                    "censored submitter receives is not evidence a third party can verify."}
    (RESULTS / "rq1_censor_latest.json").write_text(json.dumps(out, indent=1))
    md = ["# RQ1: censorship by a Fabric Raft leader (censorchan, testbed)", "", out["setup"], "", out["notes"], "",
          "| Phase | Hook on | Leader | Marked: acked / ordered | Unmarked: ordered | Ordering p50 (ms) | Blocks |",
          "|---|---|---|---|---|---|---|"]
    for ph in phases:
        m, u = ph["marked"], ph["unmarked"]
        md.append(f"| {ph['phase']} | {', '.join(ph['hook_on'])} | {ph['leader']} | "
                  f"{m['acked_success']}/{m['submitted']} / {m['ordered']}/{m['submitted']} | "
                  f"{u['ordered']}/{u['submitted']} | {ph['ordered_ms_median']} | {ph['blocks_seen']} |")
    md += ["", f"Censored exactly when a hooked node led: {expected}. Every marked transaction acknowledged "
               f"SUCCESS: {all_acked}. Every unmarked transaction ordered: {unmarked_ok}.", ""]
    (RESULTS / "rq1_censor_latest.md").write_text("\n".join(md) + "\n")
    print("\n".join(md))
    return 0 if expected and unmarked_ok else 1


if __name__ == "__main__":
    sys.exit(main())
