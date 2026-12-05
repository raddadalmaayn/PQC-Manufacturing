"""Shared helpers: canonical encoding and access to the real bridge bundles.

canonical() and sha256_hex() are byte-identical to provenance-bridge's
attestation.py, so every hash computed here (including the offChainDataHash
of a v1 bundle) matches what the Fabric ledger recorded.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RESULTS = ROOT / "results"

# Real evidence from the CCNC 2027 bridge (Ender-3, PLA, 2026 lab sessions).
_BUNDLED = Path(__file__).resolve().parent.parent / "bundles"     # copies from the public am-bridge repository
PB_DIR = Path(os.environ.get("PB_DIR", _BUNDLED if _BUNDLED.exists() else Path.home() / "provenance-bridge"))
REAL_BUNDLES = [
    "bundle_cube_done.json",
    "bundle_cube_anomaly.json",
    "bundle_cube_repeat.json",
    "bundle_bracket_done.json",
]


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_bundle(name: str) -> dict:
    return json.loads((PB_DIR / name).read_text())


def load_commitments() -> dict:
    p = PB_DIR / "commitments.json"
    return json.loads(p.read_text()) if p.exists() else {}


def environment() -> dict:
    import platform
    import cryptography
    from cryptography.hazmat.backends.openssl.backend import backend
    cpu = "unknown"
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                cpu = line.split(":", 1)[1].strip()
                break
    except OSError:
        pass
    return {
        "python": platform.python_version(),
        "cryptography": cryptography.__version__,
        "openssl": backend.openssl_version_text(),
        "cpu": cpu,
        "machine": platform.machine(),
    }
