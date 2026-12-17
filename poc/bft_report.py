"""RQ1: censorship by a Fabric BFT (SmartBFT) leader, from runs of channel bftchan (poc/fabric/PLAN_BFT.md).

Reads the pqcm-censorprobe outputs in one directory and the leader changes in its leaders.json, and writes
results/rq1_bft_<tag>.{json,md}. Which node ran the hook and where the client submitted are properties of the run,
recorded in RUNS below; the leader of each phase comes from leaders.json, which `--leaders LOGDIR` extracts from
the orderers' logs ("Changing to leader role" lines).

Run:  python3 poc/bft_report.py --leaders data/bft-local/run results/bft_local_20261216   (once, to extract)
      python3 poc/bft_report.py results/bft_local_20261216
      python3 poc/bft_report.py --repeat results/bft_local_repeat_20261216   (rep_NN/ from bft/repeat_local.sh)
"""
from __future__ import annotations

import json
import re
import statistics
import sys
import time
from pathlib import Path

from common import RESULTS

HOOKED = ["bft1"]
# phase label -> (submitted to, what the design predicts for the marked transactions)
RUNS = {
    "L1-leader-only": ("leader (bft1) only", "censored"),
    "L2-all-orderers": ("all four orderers", "delayed, then ordered after a view change"),
    "L3-dishonest-follower": ("all four orderers", "ordered without delay"),
    "L4-follower-only": ("bft1 (dishonest follower) only", "censored"),
}
SETUP = ("Channel bftchan on four Fabric v3.1.4 orderers (SmartBFT, f = 1) built with the env-gated hook in "
         "poc/fabric/pqcm-censor-bft-v3.1.4.patch, enabled on bft1 only: as leader it leaves marked requests out "
         "of its batches and does not demote itself over them, as follower it does not forward them. Fresh test CA, "
         "Fabric's sample SmartBFT timeouts (forward 5 s, complain 20 s, view change 20 s, leader heartbeat 1 min), "
         "BatchTimeout 50 ms, leader rotation off. Client signs as a member of the test client organization; every "
         "4th transaction carries the marker. Phases ran in order on one network.")


def leaders_from_logs(logdir: Path) -> list[dict]:
    pat = re.compile(r"(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d+) \S+ .*Changing to leader role, current view: (\d+), "
                     r"current leader: (\d+)")
    out = []
    for f in sorted(logdir.glob("node*.log")):
        for line in f.read_text(errors="replace").splitlines():
            m = pat.search(re.sub(r"\x1b\[[0-9;]*m", "", line))
            if m:
                out.append({"at": m.group(1), "view": int(m.group(2)), "leader": f"bft{m.group(3)}"})
    return sorted(out, key=lambda r: r["at"])


def stats(xs):
    return {"min": round(min(xs)), "median": round(statistics.median(xs)), "max": round(max(xs))} if xs else None


def main() -> int:
    args = sys.argv[1:]
    if args[0] == "--leaders":
        d = Path(args[2])
        d.mkdir(parents=True, exist_ok=True)
        (d / "leaders.json").write_text(json.dumps(leaders_from_logs(Path(args[1])), indent=1))
        print(f"wrote {d / 'leaders.json'}")
        return 0
    if args[0] == "--repeat":
        return repeat(Path(args[1]))
    d = Path(args[0])
    phases = analyze(d)
    ok = all(ph["as_predicted"] for ph in phases)
    unmarked_ok = all(ph["unmarked"]["ordered"] == ph["unmarked"]["submitted"] for ph in phases)
    acked = all(ph["marked"]["acked_success"] == ph["marked"]["submitted"] for ph in phases)
    return write_single(d, phases, ok, unmarked_ok, acked)


def analyze(d: Path) -> list[dict]:
    leaders = json.loads((d / "leaders.json").read_text())
    phases = []
    for f in sorted(d.glob("L*.json")):
        p = json.loads(f.read_text())
        to, predicted = RUNS[p["phase"]]
        start = p["started"][:19].replace("T", " ")
        lead_at_start = [r for r in leaders if r["at"][:19] <= start][-1]
        tx = p["transactions"]
        mk = [t for t in tx if t["marked"]]
        um = [t for t in tx if not t["marked"]]
        end = max((t for t in tx if t["ordered"]), key=lambda t: t["ordered_ms"])["ordered_ms"] / 1000
        t0 = time.mktime(time.strptime(start, "%Y-%m-%d %H:%M:%S"))
        stop = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t0 + p["n"] * p["gap_ms"] / 1000 + p["wait_s"] + 2))
        changes = [r for r in leaders if start < r["at"][:19] <= stop and r["view"] > lead_at_start["view"]]
        phases.append({
            "phase": p["phase"], "submitted_to": to, "hook_on": HOOKED, "leader_at_start": lead_at_start["leader"],
            "view_at_start": lead_at_start["view"], "predicted": predicted,
            "view_changes_during_phase": sorted({(r["view"], r["leader"]) for r in changes}),
            "marked": {"submitted": len(mk), "acked_success": sum(t["broadcast_status"] == "SUCCESS" for t in mk),
                       "ordered": sum(t["ordered"] for t in mk),
                       "ordered_ms": stats([t["ordered_ms"] for t in mk if t["ordered"]])},
            "unmarked": {"submitted": len(um), "acked_success": sum(t["broadcast_status"] == "SUCCESS" for t in um),
                         "ordered": sum(t["ordered"] for t in um),
                         "ordered_ms": stats([t["ordered_ms"] for t in um if t["ordered"]])},
            "watched_s": p["wait_s"], "last_ordering_s": round(end, 1), "started": p["started"],
        })
    for ph in phases:
        m, n = ph["marked"]["ordered"], ph["marked"]["submitted"]
        ph["observed"] = ("censored" if m == 0 else
                          "delayed, then ordered after a view change" if m == n and ph["view_changes_during_phase"]
                          and ph["marked"]["ordered_ms"]["min"] > 5000 else
                          "ordered without delay" if m == n and not ph["view_changes_during_phase"] else "mixed")
        ph["as_predicted"] = ph["observed"] == ph["predicted"]
        mt = [t for t in json.loads((d / f"{ph['phase'][:2]}.json").read_text())["transactions"]
              if t["marked"] and t["ordered"]]
        ph["_marked_ms"] = [t["ordered_ms"] for t in mt]
        ph["_first_marked_ms"] = mt[0]["ordered_ms"] if mt else None      # the earliest-submitted marked tx
        ph["_marked_blocks"] = len({t["block"] for t in mt})
    return phases


def repeat(d: Path) -> int:
    reps = sorted(r for r in d.glob("rep_*") if (r / "leaders.json").exists())
    per = {name: [] for name in RUNS}
    for r in reps:
        for ph in analyze(r):
            per[ph["phase"]].append(ph)
    rows = []
    for name, phs in per.items():
        ms = [x for ph in phs for x in ph["_marked_ms"]]
        um = [ph["unmarked"]["ordered_ms"]["median"] for ph in phs]
        rows.append({"phase": name, "submitted_to": RUNS[name][0], "predicted": RUNS[name][1], "repetitions": len(phs),
                     "as_predicted": sum(ph["as_predicted"] for ph in phs),
                     "leaders_at_start": sorted({ph["leader_at_start"] for ph in phs}),
                     "marked_submitted": sum(ph["marked"]["submitted"] for ph in phs),
                     "marked_acked_success": sum(ph["marked"]["acked_success"] for ph in phs),
                     "marked_ordered": sum(ph["marked"]["ordered"] for ph in phs),
                     "marked_ordered_ms": stats(ms),
                     "unmarked_submitted": sum(ph["unmarked"]["submitted"] for ph in phs),
                     "unmarked_ordered": sum(ph["unmarked"]["ordered"] for ph in phs),
                     "unmarked_p50_ms_range": [min(um), max(um)] if um else None,
                     "repetitions_with_view_change": sum(bool(ph["view_changes_during_phase"]) for ph in phs),
                     "first_marked_ordered_ms": stats([ph["_first_marked_ms"] for ph in phs
                                                       if ph["_first_marked_ms"] is not None]),
                     "repetitions_marked_in_one_block": sum(ph["_marked_blocks"] == 1 for ph in phs)})
    ok = all(r["as_predicted"] == r["repetitions"] == len(reps) for r in rows)
    tag = d.name.removeprefix("bft_")
    out = {"generated": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "source_dir": d.name, "setup": SETUP,
           "repetitions": len(reps), "fresh_network_each_repetition": True, "phases": rows,
           "all_repetitions_as_predicted": ok,
           "every_unmarked_tx_ordered": all(r["unmarked_ordered"] == r["unmarked_submitted"] for r in rows)}
    (RESULTS / f"rq1_bft_{tag}.json").write_text(json.dumps(out, indent=1))
    md = [f"# RQ1: censorship by a Fabric BFT leader, {len(reps)} repetitions ({tag})", "", SETUP,
          " Each repetition starts from a wiped network.", "",
          "| Phase | Submitted to | As predicted | Marked acked / ordered | Marked ordering ms (min/median/max) "
          "| Unmarked ordered | Unmarked p50 ms (range of reps) | Reps with view change |",
          "|---|---|---|---|---|---|---|---|"]
    for r in rows:
        mo = "/".join(str(r["marked_ordered_ms"][k]) for k in ("min", "median", "max")) if r["marked_ordered_ms"] else "none"
        md.append(f"| {r['phase']} | {r['submitted_to']} | {r['as_predicted']}/{r['repetitions']} | "
                  f"{r['marked_acked_success']}/{r['marked_submitted']} / {r['marked_ordered']}/{r['marked_submitted']} | "
                  f"{mo} | {r['unmarked_ordered']}/{r['unmarked_submitted']} | "
                  f"{r['unmarked_p50_ms_range'][0]}-{r['unmarked_p50_ms_range'][1]} | {r['repetitions_with_view_change']} |")
    l2 = next(r for r in rows if r["phase"].startswith("L2"))
    md += ["", f"All repetitions as predicted: {ok}. L2: the earliest-submitted marked transaction was ordered after "
               f"{l2['first_marked_ordered_ms']['min']}-{l2['first_marked_ordered_ms']['max']} ms (one forward plus one "
               f"complain timeout); all marked transactions of a repetition landed in one block in "
               f"{l2['repetitions_marked_in_one_block']}/{l2['repetitions']} repetitions.", ""]
    (RESULTS / f"rq1_bft_{tag}.md").write_text("\n".join(md) + "\n")
    print("\n".join(md))
    return 0 if ok else 1


def write_single(d: Path, phases: list[dict], ok: bool, unmarked_ok: bool, acked: bool) -> int:
    leaders = json.loads((d / "leaders.json").read_text())
    for ph in phases:
        for k in ("_marked_ms", "_first_marked_ms", "_marked_blocks"):
            ph.pop(k, None)
    tag = d.name.removeprefix("bft_")
    out = {"generated": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "source_dir": str(d), "setup": SETUP,
           "phases": phases, "leaders": leaders, "all_as_predicted": ok, "every_unmarked_tx_ordered": unmarked_ok,
           "every_marked_tx_acknowledged_success": acked,
           "notes": "A BroadcastResponse is a status and an info string with no signature; with several orderers "
                    "the client's status is SUCCESS once a quorum (3 of 4) acknowledged, as in the Fabric gateway."}
    (RESULTS / f"rq1_bft_{tag}.json").write_text(json.dumps(out, indent=1))
    md = [f"# RQ1: censorship by a Fabric BFT leader (bftchan, {tag})", "", SETUP, "", out["notes"], "",
          "| Phase | Submitted to | Leader at start | Marked: acked / ordered | Marked ordering ms (min/median/max) "
          "| Unmarked ordered | Unmarked p50 ms | View changes | As predicted |", "|---|---|---|---|---|---|---|---|---|"]
    for ph in phases:
        m, u = ph["marked"], ph["unmarked"]
        mo = "/".join(str(m["ordered_ms"][k]) for k in ("min", "median", "max")) if m["ordered_ms"] else \
            f"none within {ph['watched_s']:.0f} s"
        vc = ", ".join(f"view {v} -> {ld}" for v, ld in ph["view_changes_during_phase"]) or "none"
        md.append(f"| {ph['phase']} | {ph['submitted_to']} | {ph['leader_at_start']} | {m['acked_success']}/"
                  f"{m['submitted']} / {m['ordered']}/{m['submitted']} | {mo} | {u['ordered']}/{u['submitted']} | "
                  f"{u['ordered_ms']['median']} | {vc} | {ph['as_predicted']} |")
    md += ["", f"All phases as predicted: {ok}. Every unmarked transaction ordered: {unmarked_ok}. Every marked "
               f"transaction acknowledged SUCCESS: {acked}.", ""]
    (RESULTS / f"rq1_bft_{tag}.md").write_text("\n".join(md) + "\n")
    print("\n".join(md))
    return 0 if ok and unmarked_ok else 1


if __name__ == "__main__":
    sys.exit(main())
