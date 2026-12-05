"""Log service for the distributed PQ log (RQ1, step 2).

Admits signed statements under the shared admission rules (pqlog.State),
appends them to the RFC 9162 tree, returns a signed inclusion receipt, and
runs a checkpointer: after the first pending entry it waits --batch-ms (the
analogue of Fabric's BatchTimeout), signs a checkpoint (ML-DSA-44), sends it
with a consistency proof to every witness in parallel, and publishes it with
the cosignatures it got.

  POST /submit  {"entry": {...}}           -> {"index", "why", "receipt"}
  GET  /wait?index=I&timeout_ms=T          -> {"cp", "cosigs", "size", "proof"} once a checkpoint
                                              covering I has >= quorum cosignatures (long poll)
  GET  /stats                              -> sizes, checkpoint count, witness round times

Run:  python3 net_log.py --keys log_key.json --public public.json --port 18700 --batch-ms 50
"""
from __future__ import annotations

import argparse
import http.client
import json
import statistics
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import nettls
import pqlog
import sigs


class WitnessClient:
    def __init__(self, name: str, url: str, ca: str | None = None):
        self.name, self.url, self.ca = name, url, ca
        self.conn = None

    def post(self, path: str, obj: dict) -> dict | None:
        body = json.dumps(obj)
        for _ in range(2):
            try:
                if self.conn is None:
                    self.conn = nettls.connect(self.url, 5, self.ca)
                self.conn.request("POST", path, body, {"Content-Type": "application/json"})
                return json.loads(self.conn.getresponse().read())
            except (OSError, http.client.HTTPException):
                self.conn = None
        return None


class LogService:
    def __init__(self, pub: dict, key: sigs.Signer, batch_ms: int, mmd_ms: int, ca: str | None = None):
        policy = pqlog.Policy(set(pub["policy"]["registrars"]), set(pub["policy"]["certifiers"]),
                              set(pub["policy"].get("archivists", [])))
        self.log = pqlog.Log(pub["origin"], key, policy)
        self.quorum, self.batch_ms, self.mmd_ms = pub["quorum"], batch_ms, mmd_ms
        self.witnesses = [WitnessClient(w["name"], w["url"], ca) for w in pub["witnesses"]]
        self.wsize = {w.name: 0 for w in self.witnesses}
        self.lock = threading.Lock()
        self.cv = threading.Condition(self.lock)
        self.pending = threading.Event()
        self.latest = None                       # (cp, cosigs, size)
        self.rounds, self.refusals = [], 0
        self.pool = ThreadPoolExecutor(len(self.witnesses))
        threading.Thread(target=self._checkpointer, daemon=True).start()

    def submit(self, entry: dict):
        with self.lock:
            idx, why = self.log.submit(entry)
            receipt = self.log.receipt(entry, int(time.time() * 1000), self.mmd_ms) if idx is not None else None
        if idx is not None:
            self.pending.set()
        return idx, why, receipt

    def _checkpointer(self):
        while True:
            self.pending.wait()
            if self.batch_ms:
                time.sleep(self.batch_ms / 1000)
            self.pending.clear()
            with self.lock:
                size = len(self.log.tree)
                if self.latest and self.latest[2] == size:
                    continue
                cp = self.log.checkpoint(size)
                proofs = {w.name: [p.hex() for p in self.log.tree.consistency_proof(min(self.wsize[w.name], size), size)]
                          for w in self.witnesses}
            t0 = time.perf_counter()
            res = list(self.pool.map(lambda w: (w, w.post("/cosign", {"cp": cp, "proof": proofs[w.name]})),
                                     self.witnesses))
            dt = (time.perf_counter() - t0) * 1000
            cosigs = []
            for w, r in res:
                if r and r.get("cosig"):
                    cosigs.append(r["cosig"])
                    self.wsize[w.name] = r["size"]
                else:
                    self.refusals += 1
            with self.cv:
                self.rounds.append(dt)
                self.latest = (cp, cosigs, size)
                self.cv.notify_all()
            if len(cosigs) < self.quorum:        # retry until a quorum is reached
                time.sleep(0.05)
                self.pending.set()

    def wait_for(self, index: int, timeout_s: float):
        with self.cv:
            ok = self.cv.wait_for(lambda: self.latest is not None and self.latest[2] > index
                                  and len(self.latest[1]) >= self.quorum, timeout_s)
            if not ok:
                return None
            cp, cosigs, size = self.latest
            proof = [p.hex() for p in self.log.tree.inclusion_proof(index, size)]
        return {"cp": cp, "cosigs": cosigs, "size": size, "proof": proof}

    def stats(self):
        with self.lock:
            r = sorted(self.rounds)
            return {"size": len(self.log.tree), "checkpoints": len(r), "refusals": self.refusals,
                    "batch_ms": self.batch_ms,
                    "witness_round_ms_median": round(statistics.median(r), 3) if r else None,
                    "witness_round_ms_p95": round(r[int(0.95 * (len(r) - 1))], 3) if r else None}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--keys", required=True)
    ap.add_argument("--public", required=True)
    ap.add_argument("--port", type=int, default=18700)
    ap.add_argument("--batch-ms", type=int, default=50)
    ap.add_argument("--mmd-ms", type=int, default=5000)
    ap.add_argument("--tls-cert", help="serve HTTPS with this certificate (see net_keygen.py --tls)")
    ap.add_argument("--tls-key")
    a = ap.parse_args()
    pub = json.load(open(a.public))
    svc = LogService(pub, sigs.Signer.load(json.load(open(a.keys))["key"]), a.batch_ms, a.mmd_ms,
                     nettls.ca_path(pub, a.public))

    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        disable_nagle_algorithm = True   # TCP_NODELAY
        wbufsize = -1                    # headers + body leave in one write (no Nagle/delayed-ACK stall)

        def _send(self, obj, code=200):
            b = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            if self.path != "/submit":
                return self._send({"error": "not found"}, 404)
            idx, why, receipt = svc.submit(body["entry"])
            self._send({"index": idx, "why": why, "receipt": receipt})

        def do_GET(self):
            u = urlparse(self.path)
            q = {k: v[0] for k, v in parse_qs(u.query).items()}
            if u.path == "/wait":
                r = svc.wait_for(int(q["index"]), int(q.get("timeout_ms", 10000)) / 1000)
                return self._send(r if r else {"error": "timeout"}, 200 if r else 504)
            if u.path == "/stats":
                return self._send(svc.stats())
            self._send({"error": "not found"}, 404)

        def log_message(self, *args):
            pass

    httpd = ThreadingHTTPServer(("0.0.0.0", a.port), H)
    if a.tls_cert:
        nettls.serve_tls(httpd, a.tls_cert, a.tls_key)
    print(f"log {pub['origin']} on :{a.port}{' (TLS)' if a.tls_cert else ''}, batch {a.batch_ms} ms, "
          f"quorum {pub['quorum']}", flush=True)
    httpd.serve_forever()


if __name__ == "__main__":
    main()
