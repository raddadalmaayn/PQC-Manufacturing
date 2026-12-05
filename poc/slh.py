"""SLH-DSA (FIPS 205) for the PoC, through the Go/CIRCL helper poc/go/cmd/slhsvc.

pyca/cryptography has no SLH-DSA, so sigs.py routes the SLH-DSA algorithms here.
The helper is built on first use (needs the Go 1.27 toolchain, see poc/go/) and
kept running as one subprocess that answers one JSON line per request.
"""
from __future__ import annotations

import atexit
import json
import os
import shutil
import subprocess
from pathlib import Path

GO = Path(__file__).resolve().parent / "go"
BIN = GO / "bin" / "slhsvc"
ALGS = ("SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-128s")
_proc: subprocess.Popen | None = None


def available() -> bool:
    return BIN.exists() or shutil.which("go") is not None


def _svc() -> subprocess.Popen:
    global _proc
    if _proc is None:
        if not BIN.exists():
            env = {**os.environ, "GOTOOLCHAIN": os.environ.get("GOTOOLCHAIN", "go1.27.4")}
            subprocess.run(["go", "build", "-o", str(BIN), "./cmd/slhsvc"], cwd=GO, env=env, check=True)
        _proc = subprocess.Popen([str(BIN)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        atexit.register(_proc.terminate)
    return _proc


def _call(**req) -> dict:
    p = _svc()
    p.stdin.write(json.dumps(req) + "\n")
    p.stdin.flush()
    rep = json.loads(p.stdout.readline())
    if "error" in rep:
        raise ValueError(rep["error"])
    return rep


class PrivateKey:
    """FIPS 205 private key: SK.seed || SK.prf || PK.seed || PK.root (the last half is the public key)."""

    def __init__(self, alg: str, raw: bytes):
        self.alg, self.raw = alg, raw

    @classmethod
    def generate(cls, alg: str) -> "PrivateKey":
        return cls(alg, bytes.fromhex(_call(op="gen", alg=alg)["priv"]))

    @property
    def public(self) -> bytes:
        return self.raw[len(self.raw) // 2:]

    def sign(self, msg: bytes, ctx: bytes) -> bytes:
        return bytes.fromhex(_call(op="sign", alg=self.alg, priv=self.raw.hex(), msg=msg.hex(), ctx=ctx.hex())["sig"])

    def private_bytes_raw(self) -> bytes:
        return self.raw


def verify(alg: str, pub: bytes, msg: bytes, sig: bytes, ctx: bytes) -> bool:
    return _call(op="verify", alg=alg, pub=pub.hex(), msg=msg.hex(), ctx=ctx.hex(), sig=sig.hex())["ok"]
