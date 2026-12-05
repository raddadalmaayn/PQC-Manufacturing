"""Benchmark client for the distributed PQ log (RQ1, step 2). Runs on D1.

Per operation, timed end to end like the Fabric SDK benchmark:
  sign   the device signs a PRINT_JOB statement (Ed25519+ML-DSA-65), or a
         customer signs a RATING
  admit  POST /submit returns the log's signed inclusion receipt
  commit a checkpoint covering the entry has >= quorum witness cosignatures,
         and the client has verified the log signature, the cosignatures
         (fresh within 10 s) and the inclusion proof
Workloads (closed loop, like the Electronics four-org benchmark):
  seq_job     N sequential print-job statements (provenance + reputation in one entry)
  seq_rating  N sequential customer ratings
  concurrent  N print-job statements from C client threads
Design certificates and enrolments are submitted before timing starts.
Job contents are SYNTHETIC except the design hash and assessment, which come
from a real Ender-3 bundle.

Run:  python3 net_bench.py --public public.json --client-keys client_keys.json \
          --workload seq_job --n 500 --runs 3 --tag B50 --out results.json
"""
from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import socket
import statistics
import threading
import time

import nettls
import pqlog
import sigs
from common import environment

FRESH_MS = 10_000


class LogClient:
    def __init__(self, url: str, ca: str | None = None):
        self.url, self.ca, self.conn = url, ca, None

    def _req(self, method, path, body=None):
        for _ in range(3):
            try:
                if self.conn is None:
                    self.conn = nettls.connect(self.url, 30, self.ca)
                self.conn.request(method, path, json.dumps(body) if body is not None else None,
                                  {"Content-Type": "application/json"})
                r = self.conn.getresponse()
                return r.status, json.loads(r.read())
            except (OSError, http.client.HTTPException):
                self.conn = None
        raise RuntimeError(f"log unreachable: {method} {path}")

    def submit(self, entry):
        return self._req("POST", "/submit", {"entry": entry})[1]

    def wait(self, index, timeout_ms=20000):
        st, r = self._req("GET", f"/wait?index={index}&timeout_ms={timeout_ms}")
        return r if st == 200 else None

    def stats(self):
        return self._req("GET", "/stats")[1]


class Bench:
    def __init__(self, pub: dict, keys: dict):
        self.pub = pub
        L = sigs.Signer.load
        self.registrar, self.certifier = L(keys["registrar"]), L(keys["certifier"])
        self.device, self.operator = L(keys["device"]), L(keys["operator"])
        self.customers = [L(k) for k in keys["customers"]]
        sid = pqlog.subject_id
        self.dev_id, self.op_id = sid("device", self.device.public), sid("actor", self.operator.public)
        self.cu_ids = [sid("actor", c.public) for c in self.customers]
        policy = pqlog.Policy(set(pub["policy"]["registrars"]), set(pub["policy"]["certifiers"]), set())
        self.auditor = pqlog.Auditor(pub["origin"], pub["log"]["alg"], bytes.fromhex(pub["log"]["pub"]),
                                     {w["name"]: (w["alg"], bytes.fromhex(w["pub"])) for w in pub["witnesses"]},
                                     pub["quorum"], policy)

    # -- entries ---------------------------------------------------------
    def enrolments(self):
        out = []
        for role, s in [("device", self.device), ("actor", self.operator)] + [("actor", c) for c in self.customers]:
            out.append(pqlog.make_entry({"type": "ENROLL", "role": role, "subject_id": pqlog.subject_id(role, s.public),
                                         "alg": s.alg, "pub": s.public.hex()}, self.registrar))
        return out

    def design_cert(self, asset):
        return pqlog.make_entry({"type": "DESIGN_CERT", "asset_id": asset,
                                 "design_sha256": self.pub["design_sha256"]}, self.certifier)

    def job(self, asset):
        st = {"type": "PRINT_JOB", "asset_id": asset, "design_sha256": self.pub["design_sha256"],
              "device_id": self.dev_id, "rated_actor": self.op_id,
              "evidence_hash": hashlib.sha256(asset.encode()).hexdigest(),
              "assessment": self.pub["assessment"], "outcome": "PrintDone", "window": self.pub["window"],
              "synthetic": True}
        return pqlog.make_entry(st, self.device)

    def rating(self, asset, i):
        ci = i % len(self.customers)
        return pqlog.make_entry({"type": "RATING", "rater": self.cu_ids[ci], "ratee": self.op_id,
                                 "asset_id": asset, "dimension": "quality", "value": round(0.5 + (i % 50) / 100, 2),
                                 "n": i, "synthetic": True}, self.customers[ci])

    # -- one timed operation ------------------------------------------------
    def verify(self, r, entry, index) -> str | None:
        now = int(time.time() * 1000)
        fresh = [c for c in r["cosigs"] if abs(now - c["time"]) <= FRESH_MS]
        ok, why = self.auditor.accept_checkpoint(r["cp"], fresh)
        if not ok:
            return why
        if not self.auditor.check_inclusion(entry, index, [bytes.fromhex(p) for p in r["proof"]], r["cp"]):
            return "inclusion proof invalid"
        return None

    def op(self, client: LogClient, make):
        t0 = time.perf_counter()
        entry = make()
        t_sign = time.perf_counter()
        res = client.submit(entry)
        t_admit = time.perf_counter()
        if res.get("index") is None:
            return {"error": f"refused: {res.get('why')}"}
        w = client.wait(res["index"])
        if w is None:
            return {"error": "no witnessed checkpoint within 20 s"}
        bad = self.verify(w, entry, res["index"])
        t_commit = time.perf_counter()
        if bad:
            return {"error": bad}
        return {"sign_ms": (t_sign - t0) * 1e3, "admit_ms": (t_admit - t0) * 1e3,
                "commit_ms": (t_commit - t0) * 1e3, "cosigs": len(w["cosigs"])}

    def setup(self, client, entries):
        last = None
        for e in entries:
            r = client.submit(e)
            if r.get("index") is not None:
                last = r["index"]
            elif "already" not in (r.get("why") or ""):
                raise RuntimeError(f"setup refused: {r.get('why')}")
        if last is not None and client.wait(last) is None:
            raise RuntimeError("setup not witnessed")


def summarize(ops, wall_s):
    good = [o for o in ops if "error" not in o]
    errs = [o["error"] for o in ops if "error" in o]

    def s(key):
        xs = sorted(o[key] for o in good)
        if not xs:
            return None
        pick = lambda q: round(xs[min(len(xs) - 1, int(q * (len(xs) - 1)))], 2)
        return {"mean": round(statistics.mean(xs), 2), "p50": pick(0.5), "p95": pick(0.95), "p99": pick(0.99)}

    return {"n": len(ops), "ok": len(good), "errors": len(errs), "error_kinds": sorted(set(errs))[:5],
            "wall_s": round(wall_s, 3), "throughput_ops_s": round(len(good) / wall_s, 2),
            "sign_ms": s("sign_ms"), "admit_ms": s("admit_ms"), "commit_ms": s("commit_ms")}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--public", required=True)
    ap.add_argument("--client-keys", required=True)
    ap.add_argument("--workload", choices=["seq_job", "seq_rating", "concurrent"], required=True)
    ap.add_argument("--n", type=int, default=500)
    ap.add_argument("--c", type=int, default=20)
    ap.add_argument("--runs", type=int, default=1)
    ap.add_argument("--tag", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    pub = json.load(open(a.public))
    b = Bench(pub, json.load(open(a.client_keys)))
    ca = nettls.ca_path(pub, a.public)
    main_client = LogClient(pub["log"]["url"], ca)
    b.setup(main_client, b.enrolments())
    results = []
    for run in range(a.runs):
        assets = [f"{a.tag}-{a.workload}-r{run}-{i:05d}" for i in range(a.n)]
        if a.workload == "seq_rating":
            rated = f"{a.tag}-rating-target-r{run}"
            b.setup(main_client, [b.design_cert(rated)])
            b.setup(main_client, [b.job(rated)])
        else:
            b.setup(main_client, [b.design_cert(x) for x in assets])
        ops = []
        t0 = time.perf_counter()
        if a.workload == "seq_job":
            for x in assets:
                ops.append(b.op(main_client, lambda x=x: b.job(x)))
        elif a.workload == "seq_rating":
            for i in range(a.n):
                ops.append(b.op(main_client, lambda i=i: b.rating(rated, run * a.n + i)))
        else:
            nxt, lock = iter(assets), threading.Lock()

            def worker():
                cl = LogClient(pub["log"]["url"], ca)
                while True:
                    with lock:
                        x = next(nxt, None)
                    if x is None:
                        return
                    o = b.op(cl, lambda x=x: b.job(x))
                    with lock:
                        ops.append(o)
            ts = [threading.Thread(target=worker) for _ in range(a.c)]
            for t in ts:
                t.start()
            for t in ts:
                t.join()
        summ = summarize(ops, time.perf_counter() - t0)
        summ.update({"run": run, "workload": a.workload, "c": a.c if a.workload == "concurrent" else 1})
        results.append(summ)
        print(json.dumps({k: summ[k] for k in ("workload", "run", "ok", "errors", "throughput_ops_s", "commit_ms")}),
              flush=True)
    out = {"tag": a.tag, "generated": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "client_host": socket.gethostname(),
           "environment": environment(), "transport": nettls.describe(main_client.conn),
           "log_stats": main_client.stats(), "runs": results}
    json.dump(out, open(a.out, "w"), indent=1)


if __name__ == "__main__":
    main()
