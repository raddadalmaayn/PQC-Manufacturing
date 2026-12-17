"""Validate rq1.py by repetition: run it N times, keep every run's result file, and check that the outcomes do not
depend on the run (fresh keys every time) and how much the timings vary.

Writes results/rq1_repeat_<date>/run_NN.json and results/rq1_repeat_<date>.{json,md}. The last run is left as
results/rq1_latest.json, as after a single run.

Run:  python3 poc/repeat_rq1.py 30
"""
from __future__ import annotations

import json
import shutil
import statistics
import subprocess
import sys
import time
from pathlib import Path

from common import RESULTS

HERE = Path(__file__).resolve().parent


def outcome_view(r: dict) -> dict:
    """Everything in a result that should be identical across runs (outcomes, believed scores, counts)."""
    rows = lambda part: [(x["id"], x["observed"], x.get("quality_believed")) for x in r[part]["rows"]]
    return {"operator": rows("operator_attacks"), "fabric": rows("fabric_attacks"),
            "censorship": [(x["id"], x["observed"]) for x in r["censorship"]["rows"]],
            "equivalence": r["functional_equivalence"]["identical"],
            "impact": r["censorship_impact"], "impact_match": r["impact_matches_code"]["match"],
            "anchoring_window": r["anchoring_window"]["observed"],
            "history_bytes": [{k: v for k, v in c.items() if not k.endswith("_ms")} for c in r["history_costs"]]}


def profile() -> str:
    try:
        return Path("/sys/firmware/acpi/platform_profile").read_text().strip()
    except OSError:
        return "unknown"


def main() -> int:
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 30
    tag = time.strftime("%Y%m%d")
    d = RESULTS / f"rq1_repeat_{tag}"
    d.mkdir(parents=True, exist_ok=True)
    runs, checks, prof = [], [], []
    for i in range(1, n + 1):
        before = set(RESULTS.glob("rq1_2*"))
        prof.append(profile())
        p = subprocess.run([sys.executable, str(HERE / "rq1.py")], capture_output=True, text=True, cwd=HERE)
        line = next((l for l in p.stdout.splitlines() if "checks as expected" in l), "no summary line")
        checks.append(line.split(";")[0])
        shutil.copy(RESULTS / "rq1_latest.json", d / f"run_{i:02d}.json")
        for f in set(RESULTS.glob("rq1_2*")) - before:          # the per-run timestamped copies
            f.unlink()
        runs.append(json.loads((d / f"run_{i:02d}.json").read_text()))
        print(f"run {i:2d}/{n}: {checks[-1]} (exit {p.returncode}, profile {prof[-1]})", flush=True)

    ref = outcome_view(runs[0])
    identical = all(outcome_view(r) == ref for r in runs)
    all_pass = all(c.split("/")[0] == c.split("/")[1].split()[0] for c in checks)
    timing = []
    for k, size in enumerate(c["entries"] for c in runs[0]["history_costs"]):
        row = {"entries": size}
        for key in [x for x in runs[0]["history_costs"][k] if x.endswith("_ms")]:
            xs = [r["history_costs"][k][key] for r in runs]
            m = statistics.median(xs)
            row[key] = {"median": round(m, 4), "min": round(min(xs), 4), "max": round(max(xs), 4),
                        "cv_percent": round(100 * statistics.stdev(xs) / statistics.mean(xs), 1)}
        timing.append(row)
    out = {"generated": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "runs": n, "checks_per_run": checks[0],
           "every_run_all_checks_as_expected": all_pass, "outcomes_identical_across_runs": identical,
           "platform_profiles": sorted(set(prof)), "environment": runs[0]["environment"],
           "history_cost_timing": timing, "run_files": f"{d.name}/run_NN.json",
           "notes": "Fresh signing keys in every run; ratings and the impact stream are seeded. Outcomes = every "
                    "attack/censorship verdict, believed quality score, impact figure and proof size."}
    (RESULTS / f"rq1_repeat_{tag}.json").write_text(json.dumps(out, indent=1))
    md = [f"# RQ1 repeated {n} times ({out['generated']})", "",
          f"Every run all checks as expected: **{all_pass}** ({checks[0]} each). Outcomes identical across runs "
          f"(verdicts, believed scores, impact, proof sizes): **{identical}**. Platform profile: "
          f"{', '.join(out['platform_profiles'])}.", "",
          "| Entries | Timing | Median ms | Min | Max | CV % |", "|---:|---|---:|---:|---:|---:|"]
    for row in timing:
        for key, v in row.items():
            if key != "entries":
                md.append(f"| {row['entries']:,} | {key} | {v['median']} | {v['min']} | {v['max']} | {v['cv_percent']} |")
    (RESULTS / f"rq1_repeat_{tag}.md").write_text("\n".join(md) + "\n")
    print("\n".join(md))
    return 0 if all_pass and identical else 1


if __name__ == "__main__":
    sys.exit(main())
