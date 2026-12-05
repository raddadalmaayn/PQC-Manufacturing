"""RQ2, replay part: amortized PQ attestation of high-rate AM telemetry.

Streams (real data):
  daq  NIST AMMT Overhang Part X4, laser position/power feedback, 100 kHz,
       one row (X, Y, LTZ, P as recorded) per sample
  mpm  same build, co-axial melt-pool camera, 120x120 8-bit frames (14,400 B),
       ~10 kHz while the laser is on
  fff  our Ender-3 (OctoPrint) telemetry from the CCNC bundle, 106 B samples
Schemes (the recorder signs Ed25519+ML-DSA-65 checkpoints):
  per-sample  sign every sample (baseline)
  chain       h_i = SHA-256(h_{i-1} || SHA-256(sample_i)); sign the head each interval
              (what the T2+L recorder does today)
  tree        RFC 9162 Merkle tree per interval; sign (previous checkpoint, root, count)
For each stream x checkpoint interval: signature bytes per sample, proof to
disclose one sample, recorder CPU per second of data (measured by running the
real samples through the scheme on this laptop), worst-case time to evidence,
and samples left rewritable before the next checkpoint.

Run:  python3 poc/rq2_replay.py [--quick]
"""
from __future__ import annotations

import hashlib
import json
import math
import random
import statistics
import struct
import sys
import time
import zipfile
from pathlib import Path

import sigs
from common import RESULTS, ROOT, canonical, environment, load_bundle
from merkle import MerkleTree, verify_inclusion

DATA = ROOT / "data" / "nist-ammt-x4"
CTX = b"pqcm/telemetry-checkpoint/v1"
SIGNER = "Ed25519+ML-DSA-65"


# ---------------------------------------------------------------------------
# Real streams
# ---------------------------------------------------------------------------
def daq_rows(layer: int) -> list[bytes]:
    with zipfile.ZipFile(DATA / "DAQ.zip") as z, z.open(f"DAQ/DAQ_L{layer:04d}.txt") as f:
        lines = f.read().split(b"\r\n")
    start = lines.index(b"mm\tmm\tmm\tW") + 1               # after the units header line
    return [l for l in lines[start:] if l]


def mpm_frames(layer: int) -> list[bytes]:
    path = DATA / "mpm" / f"MPMcamera_L{layer:04d}.tif"
    with open(path, "rb") as f:
        head = f.read(1 << 20)
        end = "<" if head[:2] == b"II" else ">"
        ifd = struct.unpack(end + "I", head[4:8])[0]
        n = struct.unpack(end + "H", head[ifd:ifd + 2])[0]
        tags = {}
        for k in range(n):
            tag, typ, cnt, val = struct.unpack(end + "HHI4s", head[ifd + 2 + 12 * k: ifd + 14 + 12 * k])
            if typ in (3, 4) and cnt == 1:
                tags[tag] = struct.unpack(end + ("H" if typ == 3 else "I"), val[:2 if typ == 3 else 4])[0]
            elif typ == 2:
                p = struct.unpack(end + "I", val)[0]
                tags[tag] = head[p:p + cnt].decode(errors="replace")
        w, h, off = tags[256], tags[257], tags[273]
        images = int(next(x.split("=")[1] for x in tags[270].split("\n") if x.startswith("images=")))
        fb = w * h
        f.seek(off)
        blob = f.read(fb * images)
    return [blob[i * fb:(i + 1) * fb] for i in range(len(blob) // fb)]


def fff_samples():
    s = load_bundle("bundle_cube_done.json")["payload"]["observed"]["samples"]
    ts = [x["t"] for x in s]
    rate = (len(s) - 1) / (max(ts) - min(ts))
    return [canonical(x) for x in s], rate


# ---------------------------------------------------------------------------
# Schemes
# ---------------------------------------------------------------------------
def run_chain(samples, n, signer):
    t0 = time.process_time()
    head, ckpts, k = b"\x00" * 32, [], 0
    hashes = []
    for s in samples:
        hs = hashlib.sha256(s).digest()
        hashes.append(hs)
        head = hashlib.sha256(head + hs).digest()
        k += 1
        if k == n:
            ckpts.append((len(hashes), head, signer.sign(head, CTX)))
            k = 0
    if k:
        ckpts.append((len(hashes), head, signer.sign(head, CTX)))
    cpu = time.process_time() - t0
    # disclose one sample in the first full interval: previous head + hashes of the later samples in it
    i = n // 2 if n > 1 else 0
    end_idx, signed_head, sig = ckpts[0]
    proof = hashes[i + 1:end_idx]
    h = b"\x00" * 32
    for x in hashes[:i]:
        h = hashlib.sha256(h + x).digest()
    prev_head = h
    h = hashlib.sha256(prev_head + hashlib.sha256(samples[i]).digest()).digest()
    for x in proof:
        h = hashlib.sha256(h + x).digest()
    ok = h == signed_head and sigs.verify(signer.alg, signer.public, signed_head, sig, CTX)
    # proof for a sample at the start of an interval (worst case): every later hash in the interval
    return cpu, len(ckpts), ok, 32 + 32 * len(proof), 32 + 32 * (n - 1)


def run_tree(samples, n, signer):
    t0 = time.process_time()
    ckpts, prev = [], b"\x00" * 32
    for start in range(0, len(samples), n):
        t = MerkleTree()
        for s in samples[start:start + n]:
            t.append(s)
        root = t.root()
        msg = prev + root + len(t).to_bytes(8, "big")
        sig = signer.sign(msg, CTX)
        ckpts.append((t, root, msg, sig))
        prev = hashlib.sha256(msg).digest()
    cpu = time.process_time() - t0
    t, root, msg, sig = ckpts[0]
    i = len(t) // 2
    proof = t.inclusion_proof(i)
    ok = verify_inclusion(samples[i], i, len(t), proof, root) and sigs.verify(signer.alg, signer.public, msg, sig, CTX)
    return cpu, len(ckpts), ok, 32 * len(proof), 32 * math.ceil(math.log2(max(n, 2)))


def median_sign_ms(alg, size, reps=200):
    s = sigs.Signer.generate(alg)
    m = b"x" * size
    xs = []
    for _ in range(reps):
        t = time.perf_counter()
        s.sign(m, CTX)
        xs.append((time.perf_counter() - t) * 1e3)
    return statistics.median(xs)


# ---------------------------------------------------------------------------
def main() -> int:
    quick = "--quick" in sys.argv
    signer = sigs.Signer.generate(SIGNER)
    probe = sigs.Signer.generate(SIGNER)
    sig_bytes = len(probe.sign(b"x" * 72, CTX))
    t_sign_ckpt = median_sign_ms(SIGNER, 72)
    t_sign_44 = {"daq": median_sign_ms("ML-DSA-44", 38), "mpm": median_sign_ms("ML-DSA-44", 14400, 100),
                 "fff": median_sign_ms("ML-DSA-44", 106)}
    net = json.loads((RESULTS / "rq1_net_latest.json").read_text())
    commit_log = statistics.median(next(c for c in net["configs"] if c["workload"] == "seq_job")["commit_p50"])
    commit_fabric = (402.7, 413.3)                     # Electronics 2026, bridge write P50 range

    layers = [125] if quick else [125, 250]
    have_mpm = [L for L in layers if (DATA / "mpm" / f"MPMcamera_L{L:04d}.tif").exists()]
    streams = []
    for L in layers:
        rows = daq_rows(L)
        streams.append(("daq", f"NIST AMMT DAQ layer {L}", rows, 100_000.0, [0.01, 0.1, 1.0, 10.0]))
    for L in have_mpm:
        fr = mpm_frames(L)
        streams.append(("mpm", f"NIST AMMT melt-pool camera layer {L}", fr, 10_000.0, [0.01, 0.1, 1.0, 10.0]))
    fs, frate = fff_samples()
    streams.append(("fff", "Ender-3 OctoPrint (CCNC bundle_cube_done)", fs, frate, [60.0, 300.0, 900.0]))

    results, skipped = [], []
    print(f"checkpoint signer {SIGNER}: {sig_bytes} B, sign {t_sign_ckpt:.3f} ms median; "
          f"witnessed-log commit p50 {commit_log} ms, Fabric {commit_fabric[0]}-{commit_fabric[1]} ms\n")
    for key, label, samples, rate, intervals in streams:
        size = statistics.median(len(s) for s in samples)
        data_s = len(samples) / rate
        per_sample_cpu = rate * t_sign_44[key] / 1000          # cores needed to sign every sample (ML-DSA-44)
        print(f"{label}: {len(samples):,} samples of {size:.0f} B at {rate:,.4g}/s = {data_s:.2f} s of data; "
              f"per-sample ML-DSA-44 would need {per_sample_cpu:,.2f} cores and add {2420 / size:,.1f}x the data")
        for dt in intervals:
            n = max(1, round(rate * dt))
            if n > len(samples):                 # no full interval in the real recording: do not pad with invented data
                skipped.append({"label": label, "interval_s": dt, "needed": n, "available": len(samples)})
                print(f"  dt={dt:>6} s skipped: needs {n:,} samples, the recording has {len(samples):,}")
                continue
            for scheme, fn in (("chain", run_chain), ("tree", run_tree)):
                cpu, ck, ok, proof_mid, proof_worst = fn(samples, n, signer)
                util = cpu / data_s
                results.append({
                    "stream": key, "label": label, "samples": len(samples), "sample_bytes": size, "rate_hz": rate,
                    "interval_s": dt, "samples_per_checkpoint": n, "scheme": scheme, "checkpoints": ck,
                    "proof_ok": ok, "sig_bytes_per_sample": round(sig_bytes / n, 4),
                    "sig_overhead_vs_data": round(sig_bytes / n / size, 6),
                    "proof_bytes_one_sample_mid": proof_mid, "proof_bytes_one_sample_worst": proof_worst,
                    "cpu_cores_at_native_rate": round(util, 5),
                    "time_to_evidence_worst_ms_log": round(dt * 1000 + t_sign_ckpt + commit_log, 1),
                    "time_to_evidence_worst_ms_fabric": [round(dt * 1000 + t_sign_ckpt + c, 1) for c in commit_fabric],
                    "rewritable_samples_worst": n,
                    "per_sample_signing_cores": round(per_sample_cpu, 3)})
                r = results[-1]
                print(f"  dt={dt:>6} s n={n:>9,} {scheme:5s} sig/sample {r['sig_bytes_per_sample']:>10.4f} B  "
                      f"proof {proof_mid:>8,} B  cpu {util:6.3f} cores  evidence <= {r['time_to_evidence_worst_ms_log']:>9,.1f} ms"
                      f"  {'ok' if ok else 'PROOF FAILED'}")
        print()

    fails = sum(not r["proof_ok"] for r in results)
    out = {"generated": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "environment": environment(), "signer": SIGNER,
           "checkpoint_sig_bytes": sig_bytes, "checkpoint_sign_ms": round(t_sign_ckpt, 4),
           "mldsa44_sign_ms_per_sample": {k: round(v, 4) for k, v in t_sign_44.items()},
           "commit_ms": {"witnessed_log_p50": commit_log, "fabric_bridge_p50_range": commit_fabric},
           "camera_rate_note": "10 kHz from the dataset paper; layer 125 data give 15,488 frames over 1.51-1.53 s "
                               "of laser-on time (P > 10-50 W in the DAQ), i.e. about 10,200 frames/s",
           "results": results, "skipped_intervals": skipped}
    md = ["# RQ2 replay: amortized PQ attestation of AM telemetry (real data)", "",
          f"Data: NIST AMMT Overhang Part X4 (mds2-2233), DAQ and melt-pool camera, layers {layers}; our Ender-3 bundle. "
          f"Recorder signs {SIGNER} checkpoints ({sig_bytes} B, {t_sign_ckpt:.2f} ms). CPU is measured by running the "
          "real samples through each scheme in Python on this laptop (Raspberry Pi 5 pending). Time to evidence is the "
          f"worst case: the interval, plus signing, plus a commit (witnessed log p50 {commit_log} ms from "
          f"rq1_net_latest; Fabric bridge write p50 {commit_fabric[0]}–{commit_fabric[1]} ms from the Electronics paper).", "",
          f"Camera rate: {out['camera_rate_note']}.", "",
          "| Stream | Interval | Samples per checkpoint | Scheme | Signature B/sample | Proof for one sample (B) | CPU (cores) | Evidence ≤ (ms, log) | Rewritable samples |",
          "|---|---:|---:|---|---:|---:|---:|---:|---:|"]
    for r in results:
        md.append(f"| {r['label']} | {r['interval_s']} s | {r['samples_per_checkpoint']:,} | {r['scheme']} | "
                  f"{r['sig_bytes_per_sample']:.4f} | {r['proof_bytes_one_sample_mid']:,} | {r['cpu_cores_at_native_rate']:.3f} | "
                  f"{r['time_to_evidence_worst_ms_log']:,.1f} | {r['rewritable_samples_worst']:,} |")
    per = {}
    for r in results:
        per.setdefault(r["label"], (r["per_sample_signing_cores"], r["sample_bytes"]))
    md += ["", "**Per-sample signing (baseline, ML-DSA-44):** " + "; ".join(
        f"{k}: {v[0]:,.2f} cores and +{2420 / v[1]:,.1f}x data" for k, v in per.items()) + ".", "",
           "Proof for one sample: tree = inclusion proof (32 B × ⌈log₂ n⌉); chain = previous head plus the hashes of every "
           "later sample in the interval (shown for a sample in mid-interval; a sample at the start needs ~32 B × n). "
           "Every row's proof was checked against its signed checkpoint.", ""]
    if skipped:
        md += ["Skipped (interval longer than the real recording; not padded): " + "; ".join(
            f"{x['label']} at {x['interval_s']} s needs {x['needed']:,} samples, has {x['available']:,}" for x in skipped) + ".", ""]
    stamp = time.strftime("%Y%m%d-%H%M%S")
    names = [f"rq2_replay_quick_{stamp}"] if quick else [f"rq2_replay_{stamp}", "rq2_replay_latest"]
    for name in names:
        (RESULTS / f"{name}.json").write_text(json.dumps(out, indent=1))
        (RESULTS / f"{name}.md").write_text("\n".join(md) + "\n")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
