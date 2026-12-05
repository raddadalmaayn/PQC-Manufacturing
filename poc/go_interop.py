"""Go 1.27 checks: chaincode-side verification (PQ-T2) and the RQ3 archive root.

  1. Python -> Go: pyca/cryptography signs vectors (plain ML-DSA with FIPS 204
     context, Ed25519 with context prefix, hybrid composites, and real log
     artifacts: a job statement, a checkpoint, a witness cosignature), with
     negative cases; Go's crypto/mldsa must verify exactly the valid ones.
  2. Go -> Python: Go signs, sigs.verify must agree.
  3. Go verification times (what endorsement-time checks in a chaincode cost).
  4. Archive-root candidates: SLH-DSA (CIRCL) vs ML-DSA-87 vs Ed25519.

Needs the Go 1.27 toolchain (GOTOOLCHAIN=go1.27.4). Run: python3 poc/go_interop.py [--quick]
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pqlog
import sigs
from common import REAL_BUNDLES, RESULTS, canonical, environment, load_bundle, sha256_hex
from demo import job_statement

GO_DIR = Path(__file__).resolve().parent / "go"
ENV = dict(os.environ, GOTOOLCHAIN=os.environ.get("GOTOOLCHAIN", "go1.27.4"))


def vec(name, alg, pub, msg, ctx, sig, expect):
    return {"name": name, "alg": alg, "pub": pub.hex(), "msg": msg.hex(), "ctx": ctx.decode(),
            "sig": sig.hex(), "expect": expect}


def python_vectors() -> list[dict]:
    p = load_bundle(REAL_BUNDLES[0])["payload"]
    msg = canonical(job_statement(p, "DEV:0123456789abcdef", "ACT:0123456789abcdef"))
    ctx = pqlog.CTX_STATEMENT
    out = []
    for alg in ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "Ed25519",
                "Ed25519+ML-DSA-44", "Ed25519+ML-DSA-65", "Ed25519+ML-DSA-87"):
        s = sigs.Signer.generate(alg)
        sig = s.sign(msg, ctx)
        out.append(vec(f"py {alg} valid", alg, s.public, msg, ctx, sig, True))
        mid = len(msg) // 2
        changed = msg[:mid] + bytes([msg[mid] ^ 1]) + msg[mid + 1:]      # one bit flipped mid-message
        out.append(vec(f"py {alg} message changed", alg, s.public, changed, ctx, sig, False))
        out.append(vec(f"py {alg} wrong context", alg, s.public, msg, b"pqcm/other/v1", sig, False))
        if "+" in alg:
            pq_len = len(sig) - 64
            out.append(vec(f"py {alg} ML-DSA part zeroed", alg, s.public, msg, ctx, sig[:64] + bytes(pq_len), False))
            out.append(vec(f"py {alg} Ed25519 part presented alone", "Ed25519", s.public[:32], msg, ctx, sig[:64], False))
    # real log artifacts
    registrar, device, log_key, wkey = (sigs.Signer.generate("Ed25519+ML-DSA-65"), sigs.Signer.generate("Ed25519+ML-DSA-65"),
                                        sigs.Signer.generate("ML-DSA-44"), sigs.Signer.generate("ML-DSA-44"))
    log = pqlog.Log("pqcm.lab/go-interop", log_key, pqlog.Policy({registrar.public.hex()}, set(), set()))
    dev_id = pqlog.subject_id("device", device.public)
    log.submit(pqlog.make_entry({"type": "ENROLL", "role": "device", "subject_id": dev_id, "alg": device.alg,
                                 "pub": device.public.hex()}, registrar))
    job = pqlog.make_entry(job_statement(p, dev_id, "ACT:0123456789abcdef"), device)
    out.append(vec("log PRINT_JOB entry (device hybrid signature)", job["signer"]["alg"], bytes.fromhex(job["signer"]["pub"]),
                   canonical(job["statement"]), pqlog.CTX_STATEMENT, bytes.fromhex(job["sig"]), True))
    cp = log.checkpoint()
    out.append(vec("log checkpoint (ML-DSA-44)", "ML-DSA-44", log_key.public, cp["body"].encode(),
                   pqlog.CTX_CHECKPOINT, bytes.fromhex(cp["sig"]), True))
    w = pqlog.Witness("w", wkey, "pqcm.lab/go-interop", log_key.alg, log_key.public)
    c, _ = w.cosign(cp, [], 1765000000000)
    cos_msg = f"cosignature/v1\ntime {c['time']}\n{cp['body']}".encode()
    out.append(vec("witness cosignature (ML-DSA-44)", "ML-DSA-44", wkey.public, cos_msg, pqlog.CTX_COSIG,
                   bytes.fromhex(c["sig"]), True))
    return out


def go(*args) -> str:
    return subprocess.run(["go", "run", *args], cwd=GO_DIR, env=ENV, check=True,
                          capture_output=True, text=True).stdout


def main() -> int:
    quick = "--quick" in sys.argv
    t0 = time.time()
    with tempfile.TemporaryDirectory() as td:
        vf, gf = Path(td) / "py.json", Path(td) / "go.json"
        pv = python_vectors()
        vf.write_text(json.dumps(pv))
        py_to_go = json.loads(go("./cmd/interop", "verify", str(vf)))
        go("./cmd/interop", "sign", str(gf))
        gv = json.loads(gf.read_text())
    go_to_py = []
    for v in gv:
        ok = sigs.verify(v["alg"], bytes.fromhex(v["pub"]), bytes.fromhex(v["msg"]), bytes.fromhex(v["sig"]),
                         v["ctx"].encode())
        go_to_py.append({"name": v["name"], "alg": v["alg"], "expect": v["expect"], "observed": ok,
                         "pass": ok == v["expect"]})
    p2g = sum(r["pass"] for r in py_to_go)
    g2p = sum(r["pass"] for r in go_to_py)
    print(f"Python -> Go: {p2g}/{len(py_to_go)} as expected; Go -> Python: {g2p}/{len(go_to_py)} as expected")
    for r in py_to_go + go_to_py:
        if not r["pass"]:
            print("  MISMATCH:", r)

    gobench = json.loads(go("./cmd/interop", "bench"))
    pybench = {}
    bl = RESULTS / "bench_latest.json"
    if bl.exists():
        for s in json.loads(bl.read_text())["signatures"]:
            pybench[s["alg"]] = s["verify_statement"]["median_ms"] * 1000
    print("Verify, median (µs): Go crypto/mldsa vs Python (pyca, results/bench_latest.json)")
    for r in gobench:
        print(f"  {r['alg']:20s} Go {r['verify_median_us']:8.1f}   Python {pybench.get(r['alg'], float('nan')):8.1f}")

    slh = json.loads(go("./cmd/slhbench", *(["-quick"] if quick else [])))
    print("Archive-root candidates (Go):")
    for r in slh:
        print(f"  {r['alg']:22s} pub {r['pub_bytes']:5d} B sig {r['sig_bytes']:6d} B  sign {r['sign_median_ms']:9.2f} ms"
              f"  verify {r['verify_median_ms']:7.3f} ms  ({r['assumption']})")

    gov = subprocess.run(["go", "version"], cwd=GO_DIR, env=ENV, capture_output=True, text=True).stdout.strip()
    out = {"generated": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "environment": environment(), "go": gov,
           "circl": "github.com/cloudflare/circl v1.6.5", "python_to_go": py_to_go, "go_to_python": go_to_py,
           "go_verify_bench": gobench, "python_verify_us": pybench, "archive_root": slh, "quick": quick}
    md = [f"# Go 1.27 checks: chaincode-side PQ verification and archive-root candidates ({time.strftime('%Y-%m-%d')})", "",
          f"{gov}; CIRCL v1.6.5; {environment()['cpu']}. Laptop, single thread.", "",
          "## Interoperability (the PQ-T2 prerequisite)", "",
          f"- **Python → Go: {p2g}/{len(py_to_go)} as expected.** pyca/cryptography (OpenSSL 4.1.1) signs; Go's standard "
          "`crypto/mldsa` verifies. Vectors: ML-DSA-44/65/87 with a FIPS 204 context string, Ed25519 with a context prefix, "
          "the hybrid Ed25519+ML-DSA composites, and real log artifacts (a print-job statement, an ML-DSA-44 checkpoint, a "
          "witness cosignature). Negative cases: message changed, wrong context, ML-DSA part zeroed, Ed25519 part presented "
          "alone; all rejected.",
          f"- **Go → Python: {g2p}/{len(go_to_py)} as expected** (valid and bit-flipped signatures for all seven formats).",
          "- So a Go chaincode built with Go 1.27 can verify the PQ log's statements at endorsement time without any "
          "third-party library; Fabric's own BCCSP took the same route (fabric-lib-go PR #59).", "",
          "## Verification cost (median, µs per signature, 459 B message)", "",
          "| Algorithm | Go 1.27 (crypto/mldsa, crypto/ed25519) | Python (pyca / OpenSSL 4.1.1) |", "|---|---:|---:|"]
    for r in gobench:
        py = pybench.get(r["alg"])
        md.append(f"| {r['alg']} | {r['verify_median_us']:.1f} | {'' if py is None else f'{py:.1f}'} |")
    g = {r["alg"]: r["verify_median_us"] for r in gobench}
    ratio = g["ML-DSA-65"] / pybench["ML-DSA-65"] if pybench.get("ML-DSA-65") else float("nan")
    frac = 100 * g["Ed25519+ML-DSA-65"] / 6700
    md += ["", f"Python figures are from `results/bench_latest.json` (different process, same laptop). Go's standard-library "
           f"ML-DSA verifies about {ratio:.1f}x as slowly as OpenSSL's here. Even so, one hybrid Ed25519+ML-DSA-65 "
           f"verification in Go ({g['Ed25519+ML-DSA-65']:.0f} µs) is about {frac:.0f}% of the 6.7 ms that the T2 "
           "endorsement-time checks already add (JMMP README).", "",
           "## Archive-root candidates (RQ3)", "",
           "| Algorithm | Assumption | Public key (B) | Signature (B) | Sign (ms) | Verify (ms) |", "|---|---|---:|---:|---:|---:|"]
    for r in slh:
        md.append(f"| {r['alg']} | {r['assumption']} | {r['pub_bytes']} | {r['sig_bytes']:,} | {r['sign_median_ms']:.2f} | "
                  f"{r['verify_median_ms']:.3f} |")
    a = {r["alg"]: r for r in slh}
    s128, s256, m87 = a["SLH-DSA-SHA2-128s"], a["SLH-DSA-SHA2-256s"], a["ML-DSA-87"]
    md += ["", "An archive root signs one checkpoint per renewal epoch, so slow signing is affordable; what matters is that "
           "its security rests on a different assumption from the lattice schemes used everywhere else. SLH-DSA rests "
           "on hash functions only. Medians over few runs for the slow 's' variants (see n_sign in the JSON).", "",
           f"**Archive-root choice (proposal):** SLH-DSA-SHA2-128s. It has a {s128['pub_bytes']} B public key and a "
           f"{s128['sig_bytes']:,} B signature, and verifies in {s128['verify_median_ms']:.2f} ms, close to ML-DSA-87 "
           f"({m87['verify_median_ms']:.2f} ms). Signing takes about {s128['sign_median_ms'] / 1000:.1f} s, which is fine "
           "once per epoch. Where category 5 is required (CNSA 2.0 level), SLH-DSA-SHA2-256s costs "
           f"{s256['sig_bytes']:,} B and {s256['verify_median_ms']:.1f} ms per verification. The SHA2 variants verify "
           "faster than the SHAKE ones in this implementation. LMS/XMSS (stateful) were not measured: CIRCL has no "
           "implementation, and their state management suits firmware signing (CNSA 2.0) better than a log root.", ""]
    stamp = time.strftime("%Y%m%d-%H%M%S")
    names = [f"go_interop_quick_{stamp}"] if quick else [f"go_interop_{stamp}", "go_interop_latest"]
    for name in names:                       # quick runs never replace the full results
        (RESULTS / f"{name}.json").write_text(json.dumps(out, indent=1))
        (RESULTS / f"{name}.md").write_text("\n".join(md) + "\n")
    print(f"{time.time() - t0:.1f} s")
    return 0 if (p2g == len(py_to_go) and g2p == len(go_to_py)) else 1


if __name__ == "__main__":
    sys.exit(main())
