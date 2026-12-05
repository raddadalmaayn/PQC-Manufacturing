"""RQ1: what TLS costs the distributed PQ log, from two back-to-back passes on the testbed.

Reads, from one directory:
  http_seq_job.json, tls_seq_job.json   net_bench.py output (same session, same 50 ms window, 1 x 500 jobs)
  tls_handshakes.json                   poc/tls_groups.py output for a capture on D1 during the TLS pass
and writes results/rq1_net_tls_latest.{json,md}.

Run:  python3 poc/net_tls_report.py results/net_20261204
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import labcfg
from common import RESULTS

_LAB = labcfg.load()          # map lab addresses to roles; published results already carry the roles
HOSTS = {_LAB[f"PQCM_{d}"]: d for d in ("D1", "D2", "D3", "D4") if _LAB.get(f"PQCM_{d}")}
ROLES = {"D1", "D2", "D3", "D4", "laptop"}
PORTS = {"18700": "log", "18701": "witness"}


def who(endpoint: str, server: bool) -> str:
    ip, port = endpoint.rsplit(":", 1)
    host = ip if ip in ROLES else HOSTS.get(ip, "laptop")
    return f"{PORTS.get(port, port)} on {host}" if server else host


def main() -> int:
    d = Path(sys.argv[1])
    passes = {}
    for name in ("http", "tls"):
        b = json.loads((d / f"{name}_seq_job.json").read_text())
        r = b["runs"][0]
        passes[name] = {"tag": b["tag"], "generated": b["generated"], "transport": b["transport"],
                        "ok": r["ok"], "errors": r["errors"], "commit_ms": r["commit_ms"],
                        "admit_p50_ms": r["admit_ms"]["p50"], "throughput_ops_s": r["throughput_ops_s"],
                        "witness_round_ms_median": b["log_stats"]["witness_round_ms_median"],
                        "batch_ms": b["log_stats"]["batch_ms"]}
    h, t = passes["http"], passes["tls"]
    delta = {"commit_p50_ms": round(t["commit_ms"]["p50"] - h["commit_ms"]["p50"], 2),
             "commit_mean_ms": round(t["commit_ms"]["mean"] - h["commit_ms"]["mean"], 2),
             "witness_round_ms": round(t["witness_round_ms_median"] - h["witness_round_ms_median"], 3),
             "admit_p50_ms": round(t["admit_p50_ms"] - h["admit_p50_ms"], 2)}
    hs = [{"connection": f"{who(c['client'], False)} -> {who(c['server'], True)}", "selected_group": c["selected_group"],
           "offered": c["offered"], "cipher_suite": c["cipher_suite"], "pq": c["selected_is_pq_hybrid_or_pq"]}
          for c in json.loads((d / "tls_handshakes.json").read_text())]
    out = {"generated": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "source_dir": str(d), "passes": passes,
           "delta_tls_minus_http": delta, "handshakes": hs,
           "notes": "Back-to-back passes in one session on the four-org LAN (log D2, witnesses D1/D3/D4, client D1). "
                    "Python 3.12 links OpenSSL 3.0.13 on every desktop, so TLS 1.3 negotiates classical x25519 "
                    "(measured from the handshakes). Connections are kept alive: the handshake is paid once per "
                    "connection, each operation pays record protection. Raw capture deleted after parsing."}
    (RESULTS / "rq1_net_tls_latest.json").write_text(json.dumps(out, indent=1))
    md = ["# RQ1: TLS overhead of the distributed PQ log", "", out["notes"], "",
          "| Pass | OK/err. | Commit p50 (ms) | Commit p95 (ms) | Admit p50 (ms) | Witness round (ms) | Ops/s |",
          "|---|---|---|---|---|---|---|"]
    for name, p in passes.items():
        md.append(f"| {name.upper()} ({p['transport'].get('tls') or 'plain'}) | {p['ok']}/{p['errors']} | "
                  f"{p['commit_ms']['p50']} | {p['commit_ms']['p95']} | {p['admit_p50_ms']} | "
                  f"{p['witness_round_ms_median']} | {p['throughput_ops_s']} |")
    md += ["", f"TLS minus HTTP: {delta}.", "", "Handshakes captured on D1:", ""]
    md += [f"- {x['connection']}: {x['selected_group']} ({x['cipher_suite']}); offered {', '.join(x['offered'])}" for x in hs]
    (RESULTS / "rq1_net_tls_latest.md").write_text("\n".join(md) + "\n")
    print("\n".join(md))
    return 0 if all(p["errors"] == 0 for p in passes.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
