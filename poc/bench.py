"""Cost of the post-quantum layer on this machine, using the real bundles.

  1. signatures : keygen / sign / verify / sizes per algorithm, signing the
                  real job statement (what the device signs in the PQ design)
                  and the full v1 payload (what the CCNC device signs today)
  2. log        : admission (signature-checked) rate, Merkle append rate,
                  proof sizes and verify times, checkpoint + witness cosign,
                  auditor replay rate
  3. sealing    : HPKE seal / open per suite on a real bundle and a real G-code

Single thread; median and p95 over N repetitions. Laptop numbers only: the
recorder host (Raspberry Pi 5) and the Fabric peer are NOT measured here.

Run:  python3 poc/bench.py  [--quick]
"""
from __future__ import annotations

import json
import statistics
import sys
import time

import pqlog
import seal
import sigs
from common import (PB_DIR, REAL_BUNDLES, RESULTS, canonical, environment,
                    load_bundle, sha256_hex)
from merkle import MerkleTree, verify_consistency, verify_inclusion

QUICK = "--quick" in sys.argv
N = 60 if QUICK else 400


def timeit(fn, n=N) -> dict:
    xs = []
    for _ in range(n):
        t = time.perf_counter_ns()
        fn()
        xs.append((time.perf_counter_ns() - t) / 1e6)
    xs.sort()
    return {"median_ms": round(statistics.median(xs), 4),
            "p95_ms": round(xs[int(0.95 * (len(xs) - 1))], 4), "n": n}


def bench_signatures(statement: bytes, payload: bytes) -> list[dict]:
    out = []
    for alg in sigs.ALGORITHMS:
        s = sigs.Signer.generate(alg)
        sig_st = s.sign(statement, pqlog.CTX_STATEMENT)
        sig_pl = s.sign(payload, pqlog.CTX_STATEMENT)
        pub = s.public
        r = {
            "alg": alg, "quantum_safe": sigs.QUANTUM_SAFE[alg],
            "pub_bytes": len(pub), "sig_bytes": len(sig_st),
            "keygen": timeit(lambda: sigs.Signer.generate(alg), max(N // 4, 20)),
            "sign_statement": timeit(lambda: s.sign(statement, pqlog.CTX_STATEMENT)),
            "verify_statement": timeit(lambda: sigs.verify(alg, pub, statement, sig_st, pqlog.CTX_STATEMENT)),
            "sign_payload": timeit(lambda: s.sign(payload, pqlog.CTX_STATEMENT)),
            "verify_payload": timeit(lambda: sigs.verify(alg, pub, payload, sig_pl, pqlog.CTX_STATEMENT)),
        }
        assert sigs.verify(alg, pub, statement, sig_st, pqlog.CTX_STATEMENT)
        out.append(r)
        print(f"  {alg:20s} pub {r['pub_bytes']:5d} B  sig {r['sig_bytes']:5d} B  "
              f"sign {r['sign_statement']['median_ms']:.3f} ms  "
              f"verify {r['verify_statement']['median_ms']:.3f} ms")
    return out


def bench_log(payload_obj: dict) -> dict:
    res = {}
    # Admission + append with real signature checks (the log's own work and
    # the auditor's replay work are the same state machine).
    registrar = sigs.Signer.generate("Ed25519+ML-DSA-65")
    certifier = sigs.Signer.generate("Ed25519+ML-DSA-65")
    device = sigs.Signer.generate("Ed25519+ML-DSA-65")
    log_key = sigs.Signer.generate("ML-DSA-44")
    policy = pqlog.Policy({registrar.public.hex()}, {certifier.public.hex()}, set())
    dev_id = pqlog.subject_id("device", device.public)
    jobs = 300 if QUICK else 2000
    pre = [pqlog.make_entry({"type": "ENROLL", "role": "device", "subject_id": dev_id,
                             "alg": device.alg, "pub": device.public.hex()}, registrar)]
    a = payload_obj["assessment"]
    for i in range(jobs):
        asset = f"SYN-{i:06d}"
        pre.append(pqlog.make_entry({"type": "DESIGN_CERT", "asset_id": asset,
                                     "design_sha256": payload_obj["design"]["gcode_sha256"]}, certifier))
        pre.append(pqlog.make_entry({
            "type": "PRINT_JOB", "asset_id": asset, "design_sha256": payload_obj["design"]["gcode_sha256"],
            "device_id": dev_id, "rated_actor": "ACT:operator", "evidence_hash": sha256_hex(f"{i}".encode()),
            "assessment": {k: a[k] for k in ("quality", "delivery", "compliance", "rating_value")},
            "outcome": "PrintDone", "window": payload_obj["window"]}, device))
    log = pqlog.Log("bench", log_key, policy)
    t = time.perf_counter()
    for e in pre:
        idx, why = log.submit(e)
        assert idx is not None, why
    dt = time.perf_counter() - t
    sizes = [len(pqlog.entry_bytes(e)) for e in pre if e["statement"]["type"] == "PRINT_JOB"]
    res["admission"] = {"entries": len(pre), "seconds": round(dt, 3),
                        "entries_per_s": round(len(pre) / dt, 1),
                        "job_entry_bytes_json_hex": int(statistics.median(sizes)),
                        "synthetic_entries": True}
    print(f"  admission (sig-checked): {res['admission']['entries_per_s']} entries/s; "
          f"job entry {res['admission']['job_entry_bytes_json_hex']} B (JSON, hex)")

    cp = log.checkpoint()
    witness_keys = [sigs.Signer.generate("ML-DSA-44") for _ in range(3)]
    auditor = pqlog.Auditor("bench", log_key.alg, log_key.public,
                            {f"w{i}": (k.alg, k.public) for i, k in enumerate(witness_keys)},
                            2, policy)
    ws = [pqlog.Witness(f"w{i}", k, "bench", log_key.alg, log_key.public)
          for i, k in enumerate(witness_keys)]
    cos = [w.cosign(cp, [], 1)[0] for w in ws]
    res["checkpoint_sign"] = timeit(lambda: log.checkpoint())
    res["witness_cosign"] = timeit(lambda: pqlog.Witness("x", witness_keys[0], "bench", log_key.alg,
                                                         log_key.public).cosign(cp, [], 1))
    res["auditor_accept_checkpoint"] = timeit(lambda: auditor.accept_checkpoint(cp, cos))
    t = time.perf_counter()
    ok, why, _ = auditor.replay(log.entries, cp)
    dt = time.perf_counter() - t
    assert ok, why
    res["replay"] = {"entries": len(log.entries), "seconds": round(dt, 3),
                     "entries_per_s": round(len(log.entries) / dt, 1)}
    print(f"  checkpoint sign {res['checkpoint_sign']['median_ms']} ms, cosign "
          f"{res['witness_cosign']['median_ms']} ms, accept(3 cosigs) "
          f"{res['auditor_accept_checkpoint']['median_ms']} ms, replay {res['replay']['entries_per_s']} entries/s")

    # Pure Merkle costs at larger sizes (hashes only).
    merkle = []
    for n in ((1_000, 10_000) if QUICK else (1_000, 10_000, 100_000)):
        tree = MerkleTree()
        t = time.perf_counter()
        for i in range(n):
            tree.append(i.to_bytes(8, "big"))
        root = tree.root()
        append_s = time.perf_counter() - t
        idx = n // 3
        proof = tree.inclusion_proof(idx)
        cproof = tree.consistency_proof(n // 2)
        old_root = tree.root(n // 2)
        merkle.append({
            "leaves": n, "append_and_root_s": round(append_s, 3),
            "inclusion_proof_bytes": 32 * len(proof),
            "consistency_proof_bytes": 32 * len(cproof),
            "verify_inclusion": timeit(lambda: verify_inclusion(idx.to_bytes(8, "big"), idx, n, proof, root)),
            "verify_consistency": timeit(lambda: verify_consistency(n // 2, n, old_root, root, cproof)),
        })
        print(f"  merkle n={n:>7d}: build {append_s:.3f} s, inclusion proof {32 * len(proof)} B, "
              f"consistency proof {32 * len(cproof)} B")
    res["merkle"] = merkle
    return res


def bench_seal(payload: bytes, gcode: bytes | None) -> list[dict]:
    out = []
    items = [("bundle_cube_done payload", payload)]
    if gcode:
        items.append(("calibration_cube_20mm.gcode", gcode))
    for suite in seal.SUITES:
        r = seal.Recipient.generate("bench", suite)
        info = b"pqcm/evidence/v1|BENCH"
        row = {"suite": suite, "quantum_safe": seal.QUANTUM_SAFE[suite],
               "overhead_bytes": seal.overhead(suite),
               "keygen": timeit(lambda: seal.Recipient.generate("k", suite), max(N // 4, 20)),
               "items": []}
        for label, data in items:
            ct = seal.seal(data, r.public, suite, info)
            assert r.open(ct, info) == data
            row["items"].append({"item": label, "plaintext_bytes": len(data),
                                 "ciphertext_bytes": len(ct),
                                 "seal": timeit(lambda: seal.seal(data, r.public, suite, info)),
                                 "open": timeit(lambda: r.open(ct, info))})
        out.append(row)
        i0 = row["items"][0]
        print(f"  {suite:11s} +{row['overhead_bytes']:4d} B  seal {i0['seal']['median_ms']:.3f} ms  "
              f"open {i0['open']['median_ms']:.3f} ms  ({i0['plaintext_bytes']} B bundle)")
    return out


def to_markdown(r: dict) -> str:
    L = [f"# Benchmark ({r['generated']})", "",
         f"Machine: {r['environment']['cpu']}; Python {r['environment']['python']}; "
         f"cryptography {r['environment']['cryptography']}; {r['environment']['openssl']}. "
         f"Single thread, median (p95) in ms, N={N}. Laptop only: Pi 5 recorder and Fabric peer not measured.",
         "", "## Signatures (device signs the job statement)", "",
         f"Statement {r['statement_bytes']} B; full v1 payload {r['payload_bytes']} B.", "",
         "| Algorithm | PQ | Public key (B) | Signature (B) | Sign stmt | Verify stmt | Sign payload | Verify payload |",
         "|---|---|---:|---:|---:|---:|---:|---:|"]
    for s in r["signatures"]:
        f = lambda k: f"{s[k]['median_ms']:.3f} ({s[k]['p95_ms']:.3f})"
        L.append(f"| {s['alg']} | {'yes' if s['quantum_safe'] else 'no'} | {s['pub_bytes']} | {s['sig_bytes']} | "
                 f"{f('sign_statement')} | {f('verify_statement')} | {f('sign_payload')} | {f('verify_payload')} |")
    lg = r["log"]
    L += ["", "## Transparency log", "",
          f"- Admission with signature checks: **{lg['admission']['entries_per_s']} entries/s** "
          f"({lg['admission']['entries']} synthetic entries, {lg['admission']['seconds']} s); "
          f"a hybrid job entry is {lg['admission']['job_entry_bytes_json_hex']} B as JSON with hex fields.",
          f"- Auditor replay (same checks): **{lg['replay']['entries_per_s']} entries/s**.",
          f"- Checkpoint sign (ML-DSA-44): {lg['checkpoint_sign']['median_ms']} ms; witness cosign: "
          f"{lg['witness_cosign']['median_ms']} ms; auditor accepts checkpoint with 3 cosignatures: "
          f"{lg['auditor_accept_checkpoint']['median_ms']} ms.", "",
          "| Leaves | Build + root (s) | Inclusion proof (B) | Verify inclusion (ms) | Consistency proof (B) | Verify consistency (ms) |",
          "|---:|---:|---:|---:|---:|---:|"]
    for m in lg["merkle"]:
        L.append(f"| {m['leaves']:,} | {m['append_and_root_s']} | {m['inclusion_proof_bytes']} | "
                 f"{m['verify_inclusion']['median_ms']} | {m['consistency_proof_bytes']} | "
                 f"{m['verify_consistency']['median_ms']} |")
    L += ["", "## Sealing (HPKE)", "",
          "| Suite | PQ | Overhead (B) | Item | Plaintext (B) | Seal | Open |", "|---|---|---:|---|---:|---:|---:|"]
    for s in r["sealing"]:
        for it in s["items"]:
            L.append(f"| {s['suite']} | {'yes' if s['quantum_safe'] else 'no'} | {s['overhead_bytes']} | {it['item']} | "
                     f"{it['plaintext_bytes']} | {it['seal']['median_ms']:.3f} ({it['seal']['p95_ms']:.3f}) | "
                     f"{it['open']['median_ms']:.3f} ({it['open']['p95_ms']:.3f}) |")
    return "\n".join(L) + "\n"


def main() -> int:
    b = load_bundle(REAL_BUNDLES[0])
    payload_obj = b["payload"]
    statement = {"type": "PRINT_JOB", "asset_id": payload_obj["assetId"],
                 "design_sha256": payload_obj["design"]["gcode_sha256"],
                 "device_id": "DEV:0123456789abcdef", "rated_actor": "ACT:0123456789abcdef",
                 "evidence_hash": sha256_hex(canonical(payload_obj)),
                 "assessment": {k: payload_obj["assessment"][k]
                                for k in ("quality", "delivery", "compliance", "rating_value")},
                 "outcome": payload_obj["outcome"], "window": payload_obj["window"]}
    st_bytes, pl_bytes = canonical(statement), canonical(payload_obj)
    gpath = PB_DIR / "calibration_cube_20mm.gcode"
    gcode = gpath.read_bytes() if gpath.exists() else None

    print(f"Signatures (N={N})")
    s = bench_signatures(st_bytes, pl_bytes)
    print("Transparency log")
    lg = bench_log(payload_obj)
    print("Sealing (HPKE)")
    se = bench_seal(pl_bytes, gcode)

    r = {"generated": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "quick": QUICK,
         "environment": environment(), "statement_bytes": len(st_bytes),
         "payload_bytes": len(pl_bytes), "signatures": s, "log": lg, "sealing": se}
    RESULTS.mkdir(exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    tag = f"bench_quick_{stamp}" if QUICK else f"bench_{stamp}"
    md = to_markdown(r)
    targets = [tag] if QUICK else [tag, "bench_latest"]   # quick runs never replace latest
    for name in targets:
        (RESULTS / f"{name}.json").write_text(json.dumps(r, indent=1))
        (RESULTS / f"{name}.md").write_text(md)
    print(f"\nwrote results/{tag}.json and .md")
    return 0


if __name__ == "__main__":
    sys.exit(main())
