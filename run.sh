#!/usr/bin/env bash
# Merkle tests, end-to-end demo with attack matrix, and benchmark.
set -euo pipefail
cd "$(dirname "$0")"
if [ ! -x .venv/bin/python ]; then
    python3 -m venv .venv
    .venv/bin/pip install -q -r requirements.txt
fi
PY=.venv/bin/python
$PY poc/test_merkle.py
echo
$PY poc/demo.py
echo
$PY poc/rq1.py
echo
$PY poc/anchor.py
echo
if [ -f data/nist-ammt-x4/DAQ.zip ]; then
    $PY poc/rq2_replay.py "$@"
    echo
else
    echo "NIST AMMT data not downloaded: skipping poc/rq2_replay.py (see README)"
fi
if GOTOOLCHAIN=go1.27.4 go version >/dev/null 2>&1; then
    $PY poc/renewal.py          # SLH-DSA through the Go/CIRCL helper (poc/go/cmd/slhsvc)
    echo
    $PY poc/go_interop.py "$@"
    echo
else
    echo "Go 1.27 toolchain not available: skipping poc/renewal.py and poc/go_interop.py"
fi
$PY poc/bench.py "$@"
echo
$PY poc/audit.py
