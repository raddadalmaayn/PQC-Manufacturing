"""Witness service for the distributed PQ log (RQ1, step 2).

Co-signs a log checkpoint (ML-DSA-44) only if its consistency proof shows the
log grew append-only from the last checkpoint this witness signed. Same logic
as pqlog.Witness, behind HTTP/1.1 with keep-alive.

  POST /cosign  {"cp": {...}, "proof": [hex, ...]}  -> {"cosig": {...}|null, "why", "size"}
  GET  /state                                       -> {"name", "size", "root"}

Run:  python3 net_witness.py --keys witness_<name>.json --public public.json --port 18701
"""
from __future__ import annotations

import argparse
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import nettls
import pqlog
import sigs


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--keys", required=True)
    ap.add_argument("--public", required=True)
    ap.add_argument("--port", type=int, default=18701)
    ap.add_argument("--tls-cert", help="serve HTTPS with this certificate (see net_keygen.py --tls)")
    ap.add_argument("--tls-key")
    a = ap.parse_args()
    pub = json.load(open(a.public))
    mine = json.load(open(a.keys))
    key = sigs.Signer.load(mine["key"])
    w = pqlog.Witness(mine["name"], key, pub["origin"], pub["log"]["alg"], bytes.fromhex(pub["log"]["pub"]))
    lock = threading.Lock()
    counts = {"cosigned": 0, "refused": 0}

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
            if self.path != "/cosign":
                return self._send({"error": "not found"}, 404)
            proof = [bytes.fromhex(x) for x in body["proof"]]
            with lock:
                cos, why = w.cosign(body["cp"], proof, int(time.time() * 1000))
                counts["cosigned" if cos else "refused"] += 1
                size = w.size
            self._send({"cosig": cos, "why": why, "size": size})

        def do_GET(self):
            if self.path == "/state":
                with lock:
                    return self._send({"name": w.name, "size": w.size,
                                       "root": w.root.hex() if w.root else None, **counts})
            self._send({"error": "not found"}, 404)

        def log_message(self, *args):
            pass

    httpd = ThreadingHTTPServer(("0.0.0.0", a.port), H)
    if a.tls_cert:
        nettls.serve_tls(httpd, a.tls_cert, a.tls_key)
    print(f"witness {w.name} listening on :{a.port}{' (TLS)' if a.tls_cert else ''}", flush=True)
    httpd.serve_forever()


if __name__ == "__main__":
    main()
