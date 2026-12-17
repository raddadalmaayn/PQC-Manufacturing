"""Figures for the P1 manuscript, generated from the result files (system python3 with matplotlib).

fig_history.pdf  Cost of keeping a reader's view current: ledger database (linear) vs
                 witnessed log (logarithmic), from results/rq1_latest.json (history_costs; times are medians over
                 the runs in results/rq1_repeat_<date>.json).
Two panels instead of a dual axis (bytes and milliseconds are different measures).
Series colors: reference palette slots 1-2 (#2a78d6, #eb6834), validated on white
(CVD dE 24.7); identity also carried by marker shape and direct labels, so the
figure survives grayscale printing.

fig_latency.pdf  Where a sequential write's time goes around the shared 50 ms batch window (replaces a
                 table): the log and Fabric on the LAN on the same day, and Fabric on one host.
Phase colors: aqua #199e70 (before the window) and violet #4a3aa7 (after), validated on white
(CVD dE 27.2, contrast >= 3:1); the window is neutral gray because it is configured, not measured.
Exact values are printed beside each bar, so color is never the only carrier.

Run:  python3 paper/p1/gen_figures.py
"""
from __future__ import annotations

import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.ticker import FuncFormatter  # noqa: E402

HERE = Path(__file__).resolve().parent
RES = HERE.parent.parent / "results"
OUT = HERE / "figures"

INK, INK2, GRID = "#0b0b0b", "#52514e", "#e4e3df"
LEDGER, LOG = "#2a78d6", "#eb6834"
BEFORE, WINDOW, AFTER = "#199e70", "#c3c2b7", "#4a3aa7"
# Fabric result files of the earlier study: the copy shipped in this repository, else a local am-unified checkout
AMU = next((d for d in (HERE.parent.parent / "results" / "am_unified", Path.home() / "am-unified" / "results")
            if d.exists()), HERE.parent.parent / "results" / "am_unified")


def thousands(x, _):
    return f"{x:,.0f}" if x >= 1 else f"{x:g}"


def history_costs():
    """History-check costs: byte counts from rq1_latest.json (identical in every run), times as the median over the
    repeated runs of poc/repeat_rq1.py (results/rq1_repeat_<date>.json), which also checks the outcomes agree."""
    hc = json.loads((RES / "rq1_latest.json").read_text())["history_costs"]
    rep = json.loads(sorted(RES.glob("rq1_repeat_*.json"))[-1].read_text())
    assert rep["every_run_all_checks_as_expected"] and rep["outcomes_identical_across_runs"]
    med = {t["entries"]: t for t in rep["history_cost_timing"]}
    return [{k: (med[c["entries"]][k]["median"] if k.endswith("_ms") else v) for k, v in c.items()} for c in hc], rep


def main():
    OUT.mkdir(exist_ok=True)
    hc, _ = history_costs()
    n = [c["entries"] for c in hc]
    series = {
        "bytes": ([c["ledger_extend_bytes_min"] for c in hc], [c["log_extend_bytes"] for c in hc]),
        "ms": ([c["ledger_extend_ms"] for c in hc], [c["log_extend_ms"] for c in hc]),
    }
    plt.rcParams.update({"font.size": 8, "axes.edgecolor": INK2, "axes.labelcolor": INK, "xtick.color": INK2,
                         "ytick.color": INK2, "axes.linewidth": 0.6, "pdf.fonttype": 42})
    fig, axes = plt.subplots(1, 2, figsize=(6.6, 2.5))
    # label formats (ledger, log) match Table 5's columns
    panels = (("bytes", "(a) Data a reader must fetch (bytes)", ("{:,.0f} B", "{:,.0f} B")),
              ("ms", "(b) Time to verify (ms, one core)", ("{:,.2f} ms", "{:.3f} ms")))
    for ax, (key, title, fmt) in zip(axes, panels):
        led, lg = series[key]
        ax.plot(n, led, color=LEDGER, lw=1.6, marker="o", ms=5, mec="white", mew=1.2, label="Ledger database")
        ax.plot(n, lg, color=LOG, lw=1.6, marker="s", ms=5, mec="white", mew=1.2, label="Witnessed log")
        ax.set_xscale("log")
        ax.set_yscale("log")
        ax.set_xticks(n)
        ax.xaxis.set_major_formatter(FuncFormatter(thousands))
        ax.yaxis.set_major_formatter(FuncFormatter(thousands))
        ax.set_xlabel("Entries in the history")
        ax.set_title(title, fontsize=8, color=INK, loc="left")
        ax.grid(True, which="major", color=GRID, lw=0.6, ls="-")
        ax.set_axisbelow(True)
        for side in ("top", "right"):
            ax.spines[side].set_visible(False)
        # direct labels at the largest size, in text ink (identity: marker beside the line)
        ax.annotate(fmt[0].format(led[-1]), (n[-1], led[-1]), xytext=(-7, 5), textcoords="offset points",
                    ha="right", va="bottom", fontsize=7, color=INK2)
        ax.annotate(fmt[1].format(lg[-1]), (n[-1], lg[-1]), xytext=(-7, 4), textcoords="offset points",
                    ha="right", va="bottom", fontsize=7, color=INK2)
        lo = min(min(led), min(lg))
        hi = max(max(led), max(lg))
        ax.set_ylim(lo / 2.5, hi * 4)
        ax.set_xlim(n[0] / 1.6, n[-1] * 1.6)
    h, l_ = axes[0].get_legend_handles_labels()
    fig.legend(h, l_, loc="upper center", ncol=2, frameon=False, fontsize=8, bbox_to_anchor=(0.5, 1.03))
    fig.tight_layout(rect=(0, 0, 1, 0.92))
    fig.savefig(OUT / "fig_history.pdf")
    fig.savefig(OUT / "fig_history.png", dpi=160)
    print(f"wrote {OUT / 'fig_history.pdf'}")


def latency_rows():
    """Same sources as gen_tables.py: medians of each phase, and the median total."""
    tl = json.loads((RES / "rq1_net_tls_latest.json").read_text())["passes"]["http"]
    w = tl["batch_ms"]
    log_after = tl["commit_ms"]["p50"] - tl["admit_p50_ms"] - w          # witness round + client checks
    lan = json.loads((RES / "fabric_baseline_20261204" / "analysis.json").read_text())["per_condition"]["C"]["median_across_runs"]
    host = json.loads((AMU / "phase12-20260812T032452Z/bt50ms/seq/analysis.json").read_text())["per_condition"]["A"]["median_across_runs"]
    return w, [
        ("Witnessed log, LAN", tl["admit_p50_ms"], log_after, tl["commit_ms"]["p50"]),
        ("Fabric provenance, one host", host["endorse_median"], host["order_commit_median"] - w, host["p50"]),
        ("Fabric bridge, LAN", lan["endorse_median"], lan["order_commit_median"] - w, lan["p50"]),
    ]


def fig_latency():
    w, rows = latency_rows()
    plt.rcParams.update({"font.size": 8, "axes.edgecolor": INK2, "axes.labelcolor": INK, "xtick.color": INK2,
                         "ytick.color": INK, "axes.linewidth": 0.6, "pdf.fonttype": 42})
    fig, ax = plt.subplots(figsize=(6.6, 2.15))
    for k, (name, before, after, total) in enumerate(rows):
        y = len(rows) - 1 - k
        lefts = [0, before, before + w]
        for left, width, color in zip(lefts, [before, w, after], [BEFORE, WINDOW, AFTER]):
            ax.barh(y, width, left=left, height=0.52, color=color, edgecolor="white", linewidth=1.5)
        ax.plot([total, total], [y - 0.34, y + 0.34], color=INK, lw=1.2)              # median total
        ax.annotate(f"{total:.1f} ms   ({before:.1f} + {w} + {after:.1f})", (max(total, before + w + after), y),
                    xytext=(8, 0), textcoords="offset points", va="center", ha="left", fontsize=7.5, color=INK)
    ax.set_yticks(range(len(rows)))
    ax.set_yticklabels([r[0] for r in reversed(rows)])
    ax.set_xlim(0, 820)
    ax.set_xlabel("Milliseconds per sequential write (medians)")
    ax.grid(True, axis="x", color=GRID, lw=0.6)
    ax.set_axisbelow(True)
    for side in ("top", "right", "left"):
        ax.spines[side].set_visible(False)
    ax.tick_params(axis="y", length=0)
    from matplotlib.patches import Patch
    from matplotlib.lines import Line2D
    handles = [Patch(color=BEFORE, label="before the window"),
               Patch(color=WINDOW, label=f"batch window ({w} ms, configured)"),
               Patch(color=AFTER, label="after the window"),
               Line2D([0], [0], color=INK, lw=1.2, label="median total")]
    fig.legend(handles=handles, loc="upper center", ncol=4, frameon=False, fontsize=7, bbox_to_anchor=(0.5, 1.0),
               handlelength=1.2, columnspacing=1.4)
    fig.tight_layout(rect=(0, 0, 1, 0.88))
    fig.savefig(OUT / "fig_latency.pdf")
    fig.savefig(OUT / "fig_latency.png", dpi=160)
    print(f"wrote {OUT / 'fig_latency.pdf'}")


if __name__ == "__main__":
    main()
    fig_latency()
