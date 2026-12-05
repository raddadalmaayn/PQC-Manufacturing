"""RQ3: keeping provenance verifiable across algorithm retirements.

Evidence records in the style of RFC 4998 (Evidence Record Syntax), with one
change: the timestamp is a witnessed PQ checkpoint, not a classical RFC 3161
time-stamp authority. A step's attested time is the time at which a quorum of
witnesses had co-signed a checkpoint containing it (the quorum-th earliest
cosignature time), so the log operator alone cannot back-date anything.

  initial            stamp H(D) for the data object D (a signed provenance record)
  timestamp renewal  stamp H(previous step) under a stronger signature algorithm,
                     before the old one is retired
  hash renewal       stamp H(H(D) || H(all previous steps)) under a new hash,
                     before the old hash is retired

Verification at time V succeeds only if every step verifies, each step's
algorithms and witness keys were still sound when the next step was attested
(or at V for the last one), the data's hash was rebound before it was retired,
and the data's own (classical) signature was made, i.e. attested, before its
algorithm was retired. All four are one invariant: whatever a piece of evidence
rests on must be covered by newer evidence before it fails.

Three groups of scenarios:
  R1-R10   planned retirements (Ed25519 at Q-day, ML-DSA-44, SHA-256)
  R11-R16  an unannounced break of module lattices: renewal into SLH-DSA
           (FIPS 205, via Go/CIRCL) and a parallel hash-based chain
  W1-W10   witness keys over decades: compromise, dissolution, rotation
The retirement dates are scenario parameters, not predictions.

Run:  python3 poc/renewal.py      (SLH-DSA needs the Go 1.27 toolchain, see poc/go/)
"""
from __future__ import annotations

import copy
import hashlib
import json
import sys
import time

import pqlog
import sigs
import slh
from common import RESULTS, canonical, environment, load_bundle
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from merkle import MerkleTree, verify_inclusion

# Planned retirements. None = not retired in the scenario; an algorithm missing here counts as retired.
RETIRED_AT = {"Ed25519": 1000, "ML-DSA-44": 2000, "ML-DSA-87": None, "SLH-DSA-SHA2-128s": None,
              "SLH-DSA-SHAKE-128s": None, "sha256": 3000, "sha3_512": None, "shake256": None}
# An unannounced cryptanalytic result against module lattices at t=1800 retires every ML-DSA set at once.
LATTICE_BREAK = {**RETIRED_AT, "ML-DSA-44": 1800, "ML-DSA-87": 1800}
# Conservative policy: a signature algorithm falls with the hash it is built on.
RESTS_ON = {"ML-DSA-44": "shake256", "ML-DSA-87": "shake256",
            "SLH-DSA-SHA2-128s": "sha256", "SLH-DSA-SHAKE-128s": "shake256"}
QUORUM = 2
rows: list[dict] = []
stamp_seconds: dict[str, list[float]] = {}


def H(name: str, b: bytes) -> bytes:
    return hashlib.new(name, b).digest()


def retired_at(alg: str, policy: dict) -> int | None:
    dates = [policy.get(a, 0) for a in (alg, RESTS_ON.get(alg)) if a]
    known = [d for d in dates if d is not None]
    return min(known) if known else None


def valid_at(alg: str, t: int, policy: dict) -> bool:
    r = retired_at(alg, policy)
    return r is None or t < r


class TimestampLog:
    """A witnessed log used as a time-stamp authority: leaves are digests."""

    def __init__(self, name: str, alg: str, hash_name: str, witnesses: int = 3):
        self.name, self.alg, self.hash_name = name, alg, hash_name
        self.key = sigs.Signer.generate(alg)
        self.tree = MerkleTree(hash_name)
        self.witnesses = [pqlog.Witness(f"{name}/w{i}", sigs.Signer.generate(alg), name, alg, self.key.public,
                                        hash_name) for i in range(witnesses)]

    def trust(self) -> dict:
        """What a verifier pins: the log key, and every key each witness has used, with its service period."""
        return {"alg": self.alg, "hash": self.hash_name, "log_pub": self.key.public.hex(),
                "witnesses": {w.name: [{"pub": w.key.public.hex(), "from": 0, "until": None, "compromised": None}]
                              for w in self.witnesses}}

    def stamp(self, digest: bytes, now: int) -> dict:
        t0 = time.perf_counter()
        idx = self.tree.append(digest)
        size = len(self.tree)
        body = pqlog.checkpoint_body(self.name, size, self.tree.root())
        cp = {"body": body, "alg": self.alg, "sig": self.key.sign(body.encode(), pqlog.CTX_CHECKPOINT).hex()}
        cosigs = []
        for w in self.witnesses:
            proof = self.tree.consistency_proof(w.size, size) if w.root is not None else []
            c, _ = w.cosign(cp, proof, now)
            if c:
                cosigs.append(c)
        stamp_seconds.setdefault(self.name, []).append(time.perf_counter() - t0)
        return {"tsa": self.name, "hash": self.hash_name, "alg": self.alg, "index": idx, "cp": cp,
                "cosigs": cosigs, "proof": [p.hex() for p in self.tree.inclusion_proof(idx, size)]}


def cosig_msg(t: int, body: str) -> bytes:
    return f"cosignature/v1\ntime {t}\n{body}".encode()


def verify_token(tok: dict, digest: bytes, trust: dict) -> tuple[bool, str, list]:
    """Signatures and inclusion only. Returns, per distinct witness, (claimed time, key record) for cosignatures
    that verify under the key the witness had in service at that time; key compromise is judged by verify_er."""
    t = trust.get(tok["tsa"])
    if t is None or t["alg"] != tok["alg"] or t["hash"] != tok["hash"]:
        return False, "unknown time-stamp log", []
    if not pqlog.checkpoint_valid(tok["cp"], tok["alg"], bytes.fromhex(t["log_pub"])):
        return False, "checkpoint signature invalid", []
    good: dict[str, tuple[int, dict]] = {}
    for c in tok["cosigs"]:
        if c["witness"] in good:
            continue                                     # one vote per witness
        for k in t["witnesses"].get(c["witness"], []):
            in_service = k["from"] <= c["time"] and (k["until"] is None or c["time"] < k["until"])
            if in_service and sigs.verify(tok["alg"], bytes.fromhex(k["pub"]), cosig_msg(c["time"], tok["cp"]["body"]),
                                          bytes.fromhex(c["sig"]), pqlog.CTX_COSIG):
                good[c["witness"]] = (c["time"], k)
                break
    if len(good) < QUORUM:
        return False, f"only {len(good)} trusted witness cosignatures", []
    _, size, root = pqlog.parse_body(tok["cp"]["body"])
    if not verify_inclusion(digest, tok["index"], size, [bytes.fromhex(p) for p in tok["proof"]], root, tok["hash"]):
        return False, "digest not in the stamped checkpoint", []
    return True, "ok", list(good.values())


def step_digest(kind: str, h: str, data: bytes, prev_steps: list[dict]) -> bytes:
    if kind == "initial":
        return H(h, data)
    if kind == "timestamp_renewal":
        return H(h, canonical(prev_steps[-1]))
    return H(h, H(h, data) + H(h, canonical(prev_steps)))          # hash_renewal


def add_step(er: list[dict], kind: str, tsa: TimestampLog, data: bytes, now: int) -> list[dict]:
    d = step_digest(kind, tsa.hash_name, data, er)
    return er + [{"kind": kind, "token": tsa.stamp(d, now)}]


def legacy_signature_ok(data: bytes) -> tuple[bool, str]:
    """D is a v1 bundle: Ed25519 over canonical(payload) by the embedded device key."""
    b = json.loads(data)
    att = b["attestation"]
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(att["pubkey"])).verify(
            bytes.fromhex(att["signature"]), canonical(b["payload"]))
        return True, att["alg"]
    except (InvalidSignature, ValueError):
        return False, att["alg"]


def verify_er(data: bytes, er: list[dict], trust: dict, at: int, policy: dict = RETIRED_AT) -> tuple[bool, str, list]:
    cos = []
    for i, step in enumerate(er):
        tok = step["token"]
        ok, why, c = verify_token(tok, step_digest(step["kind"], tok["hash"], data, er[:i]), trust)
        if not ok:
            return False, f"step {i} ({step['kind']}): {why}", []
        cos.append(c)
    # Witness keys, newest step first: a step's witnesses must be uncompromised until the next step attested it
    # (or until now for the newest step), so its attested time depends only on keys that were sound then.
    times: list = [None] * len(er)
    until = at
    for i in reversed(range(len(er))):
        sound = sorted(t for t, k in cos[i] if k["compromised"] is None or k["compromised"] > until)
        if len(sound) < QUORUM:
            return False, f"step {i}: only {len(sound)} witness keys still uncompromised at {until}", times
        times[i] = until = sound[QUORUM - 1]
    for i, step in enumerate(er):                       # each step's algorithms until the next step (or now)
        until = times[i + 1] if i + 1 < len(er) else at
        for alg in (step["token"]["alg"], step["token"]["hash"]):
            if not valid_at(alg, until, policy):
                return False, (f"step {i}: {alg} retired at {retired_at(alg, policy)} before it was renewed "
                               f"(next {until})"), times
    data_hash = er[0]["token"]["hash"]                  # the data's own hash must be rebound in time
    for i, step in enumerate(er[1:], 1):
        if step["kind"] == "hash_renewal":
            if not valid_at(data_hash, times[i], policy):
                return False, f"data hash {data_hash} retired before the hash renewal at {times[i]}", times
            data_hash = step["token"]["hash"]
    if not valid_at(data_hash, at, policy):
        return False, f"data still bound only by {data_hash}, retired at {retired_at(data_hash, policy)}", times
    sig_ok, sig_alg = legacy_signature_ok(data)
    if not sig_ok:
        return False, "the record's own signature does not verify", times
    if not valid_at(sig_alg, times[0], policy):
        return False, (f"record first attested at {times[0]}, after {sig_alg} was retired "
                       f"({retired_at(sig_alg, policy)})"), times
    return True, f"valid; attested times {times}", times


def verify_any(data: bytes, chains: dict, trust: dict, at: int, policy: dict) -> tuple[bool, str]:
    """Parallel evidence: the record is valid if any one chain is."""
    res = {name: verify_er(data, er, trust, at, policy)[:2] for name, er in chains.items()}
    return any(ok for ok, _ in res.values()), "; ".join(f"{n}: {w}" for n, (_, w) in res.items())


def row(rid, group, what, expected, ok, detail, limitation=False):
    obs = "VALID" if ok else "INVALID"
    rows.append({"id": rid, "group": group, "check": what, "expected": expected, "observed": obs,
                 "pass": obs == expected, "limitation": limitation, "detail": detail})
    print(f"  {'ok ' if obs == expected else 'XX '}{rid:4s} {what:74s} {obs:8s} {detail[:90]}")


def forged_record(real: bytes) -> bytes:
    """A Q-day forgery: the attacker holds a (stand-in) device's Ed25519 key and raises the quality score."""
    k = Ed25519PrivateKey.generate()
    p = copy.deepcopy(json.loads(real)["payload"])
    p["assessment"]["quality"] = 1.0
    return canonical({"payload": p, "attestation": {
        "alg": "Ed25519", "signed_field": "payload", "device_id": "DEV:standin",
        "pubkey": k.public_key().public_bytes_raw().hex(), "signature": k.sign(canonical(p)).hex()}})


def backdated_step(tsa: TimestampLog, data: bytes, claimed: int, witnesses: list) -> list[dict]:
    """The log key and the given witness keys sign a fresh one-leaf checkpoint with a back-dated time."""
    tree = MerkleTree(tsa.hash_name)
    tree.append(H(tsa.hash_name, data))
    body = pqlog.checkpoint_body(tsa.name, 1, tree.root())
    cp = {"body": body, "alg": tsa.alg, "sig": tsa.key.sign(body.encode(), pqlog.CTX_CHECKPOINT).hex()}
    cosigs = [{"witness": w.name, "time": claimed, "sig": w.key.sign(cosig_msg(claimed, body), pqlog.CTX_COSIG).hex()}
              for w in witnesses]
    return [{"kind": "initial", "token": {"tsa": tsa.name, "hash": tsa.hash_name, "alg": tsa.alg, "index": 0,
                                          "cp": cp, "cosigs": cosigs, "proof": []}}]


def with_keys(trust: dict, log: str, change) -> dict:
    """Copy of the trust store with change(index, key list) applied to each witness of one log."""
    t = copy.deepcopy(trust)
    for i, name in enumerate(sorted(t[log]["witnesses"])):
        change(i, t[log]["witnesses"][name])
    return t


def compromised(n: int, at: int):
    def change(i, keys):
        if i < n:
            keys[0]["compromised"] = at
    return change


def main() -> int:
    if not slh.available():
        print("SLH-DSA needs the Go toolchain (poc/go); not run")
        return 1
    tsa_a = TimestampLog("tsa-A/ML-DSA-44/sha256", "ML-DSA-44", "sha256")
    tsa_b = TimestampLog("tsa-B/ML-DSA-87/sha256", "ML-DSA-87", "sha256")
    tsa_c = TimestampLog("tsa-C/ML-DSA-87/sha3-512", "ML-DSA-87", "sha3_512")
    tsa_d = TimestampLog("tsa-D/SLH-DSA-SHA2-128s/sha256", "SLH-DSA-SHA2-128s", "sha256")
    tsa_e = TimestampLog("tsa-E/SLH-DSA-SHAKE-128s/sha3-512", "SLH-DSA-SHAKE-128s", "sha3_512")
    logs = (tsa_a, tsa_b, tsa_c, tsa_d, tsa_e)
    trust = {t.name: t.trust() for t in logs}
    real = canonical(load_bundle("bundle_cube_done.json"))     # real Ender-3 v1 bundle (Ed25519)
    print(f"Planned retirements: {RETIRED_AT}\nLattice break: {LATTICE_BREAK}\n"
          f"Data object: bundle_cube_done.json ({len(real)} B, Ed25519-signed)\n")

    er0 = add_step([], "initial", tsa_a, real, now=100)
    er1 = add_step(er0, "timestamp_renewal", tsa_b, real, now=1500)
    er2 = add_step(er1, "hash_renewal", tsa_c, real, now=2500)
    late = add_step(er0, "timestamp_renewal", tsa_b, real, now=2200)
    er_ad = add_step(er0, "timestamp_renewal", tsa_d, real, now=1500)          # lattice -> hash-based
    er_ad_late = add_step(er0, "timestamp_renewal", tsa_d, real, now=1900)     # after the lattice break
    d0 = add_step([], "initial", tsa_d, real, now=100)                         # parallel hash-based chain
    d1 = add_step(d0, "hash_renewal", tsa_e, real, now=2500)                   # SHA-2 -> SHA-3, still hash-based
    forged = forged_record(real)

    print("Planned retirements")
    ok, why, _ = verify_er(real, er0, trust, 500)
    row("R1", "planned", "initial stamp only, verified at t=500", "VALID", ok, why)
    ok, why, _ = verify_er(real, er0, trust, 1200)
    row("R2", "planned", "after Q-day for Ed25519 (t=1200): signature attested at t=100", "VALID", ok, why)
    ok, why, _ = verify_er(real, er0, trust, 2100)
    row("R3", "planned", "t=2100, ML-DSA-44 retired, never renewed", "INVALID", ok, why)
    ok, why, _ = verify_er(real, er1, trust, 2100)
    row("R4", "planned", "t=2100, timestamp renewal to ML-DSA-87 at t=1500", "VALID", ok, why)
    ok, why, _ = verify_er(real, er1, trust, 3100)
    row("R5", "planned", "t=3100, SHA-256 retired, no hash renewal", "INVALID", ok, why)
    ok, why, _ = verify_er(real, er2, trust, 3100)
    row("R6", "planned", "t=3100, hash renewal to SHA3-512 at t=2500", "VALID", ok, why)
    ok, why, _ = verify_er(real, late, trust, 2300)
    row("R7", "planned", "renewal done too late (t=2200, after ML-DSA-44 retired)", "INVALID", ok, why)
    tampered = bytearray(real)
    tampered[len(tampered) // 2] ^= 1
    ok, why, _ = verify_er(bytes(tampered), er2, trust, 3100)
    row("R8", "planned", "one byte of the record changed", "INVALID", ok, why)
    er_f = add_step([], "initial", tsa_b, forged, now=1100)     # the forgery stamped honestly after Q-day
    ok, why, _ = verify_er(forged, er_f, trust, 1200)
    row("R9", "planned", "Q-day forgery with a valid Ed25519 signature, stamped at t=1100", "INVALID", ok, why)
    bad = copy.deepcopy(er0)                                    # the operator re-signs with witnesses it controls
    fake = [sigs.Signer.generate("ML-DSA-44") for _ in range(2)]
    bad[0]["token"]["cosigs"] = [{"witness": f"{tsa_a.name}/w{i}", "time": 50,
                                  "sig": f.sign(cosig_msg(50, bad[0]["token"]["cp"]["body"]), pqlog.CTX_COSIG).hex()}
                                 for i, f in enumerate(fake)]
    ok, why, _ = verify_er(real, bad, trust, 500)
    row("R10", "planned", "back-dated cosignatures from witnesses the operator controls", "INVALID", ok, why)

    print("Unannounced lattice break at t=1800")
    ok, why, _ = verify_er(real, er1, trust, 2100, LATTICE_BREAK)
    row("R11", "lattice", "renewed within lattices (ML-DSA-44 -> ML-DSA-87 at t=1500)", "INVALID", ok, why)
    ok, why, _ = verify_er(real, er_ad, trust, 2100, LATTICE_BREAK)
    row("R12", "lattice", "renewed into SLH-DSA-SHA2-128s at t=1500, before the break", "VALID", ok, why)
    ok, why, _ = verify_er(real, er_ad_late, trust, 2100, LATTICE_BREAK)
    row("R13", "lattice", "renewed into SLH-DSA at t=1900, after the break", "INVALID", ok, why)
    ok, why = verify_any(real, {"lattice": er1, "hash-based": d0}, trust, 2100, LATTICE_BREAK)
    row("R14", "lattice", "lattice chain plus a parallel SLH-DSA chain from t=100", "VALID", ok, why)
    sha_too = {**LATTICE_BREAK}                                  # SHA-256 also retires at 3000 (as planned)
    ok, why, _ = verify_er(real, d0, trust, 3100, sha_too)
    row("R15", "lattice", "t=3100: SHA-256 retired; SLH-DSA-SHA2 chain without hash renewal", "INVALID", ok, why)
    ok, why, _ = verify_er(real, d1, trust, 3100, sha_too)
    row("R16", "lattice", "t=3100: hash renewal into SLH-DSA-SHAKE/SHA3-512 at t=2500", "VALID", ok, why)

    print("Witness keys over decades (planned retirements)")
    a, b, c = tsa_a.name, tsa_b.name, tsa_c.name
    ok, why, _ = verify_er(real, er1, with_keys(trust, a, compromised(1, 1200)), 2100)
    row("W1", "witness", "1 of 3 initial-step witness keys compromised at t=1200, before renewal", "VALID", ok, why)
    ok, why, _ = verify_er(real, er1, with_keys(trust, a, compromised(2, 1200)), 2100)
    row("W2", "witness", "2 of 3 initial-step witness keys compromised at t=1200, before renewal", "INVALID", ok, why)
    ok, why, _ = verify_er(real, er1, with_keys(trust, a, compromised(2, 1800)), 2100)
    row("W3", "witness", "2 of 3 initial-step witness keys compromised at t=1800, after renewal", "VALID", ok, why)

    def dissolved(i, keys):
        if i == 0:
            keys[0]["until"] = 600
    ok, why, _ = verify_er(real, er1, with_keys(trust, a, dissolved), 2100)
    row("W4", "witness", "a witness organization dissolved at t=600, key destroyed", "VALID", ok, why)

    new_keys = [sigs.Signer.generate(tsa_b.alg).public.hex() for _ in tsa_b.witnesses]

    def rotated(keep_history):
        def change(i, keys):
            keys[0]["until"] = 1800
            keys.append({"pub": new_keys[i], "from": 1800, "until": None, "compromised": None})
            if not keep_history:
                del keys[0]
        return change
    ok, why, _ = verify_er(real, er1, with_keys(trust, b, rotated(True)), 2100)
    row("W5", "witness", "renewal-step witnesses rotate keys at t=1800; old keys kept", "VALID", ok, why)
    ok, why, _ = verify_er(real, er1, with_keys(trust, b, rotated(False)), 2100)
    row("W6", "witness", "same rotation; trust store keeps only current keys", "INVALID", ok, why)
    ok, why, _ = verify_er(real, er2, with_keys(trust, c, compromised(2, 3050)), 3100)
    row("W7", "witness", "2 of 3 newest-step witness keys compromised at t=3050, not renewed", "INVALID", ok, why)
    fake_er = backdated_step(tsa_a, forged, 50, tsa_a.witnesses[:2])
    ok, why, _ = verify_er(forged, fake_er, with_keys(trust, a, compromised(2, 1200)), 1400)
    row("W8", "witness", "Q-day forgery back-dated to t=50 with stolen keys; theft published", "INVALID", ok, why)
    ok, why, _ = verify_er(forged, fake_er, trust, 1400)
    row("W9", "witness", "same forgery; theft never published", "VALID", ok, why, limitation=True)
    dup = backdated_step(tsa_a, forged, 50, tsa_a.witnesses[:1])
    dup[0]["token"]["cosigs"] *= 2
    ok, why, _ = verify_er(forged, dup, trust, 500)
    row("W10", "witness", "one witness's cosignature repeated to fake a quorum", "INVALID", ok, why)

    sizes = {"initial": len(canonical(er0[0])), "timestamp_renewal": len(canonical(er1[1])),
             "hash_renewal": len(canonical(er2[2])), "evidence_record_total": len(canonical(er2)),
             "slh_timestamp_renewal": len(canonical(er_ad[1])), "slh_initial": len(canonical(d0[0])),
             "slh_shake_hash_renewal": len(canonical(d1[1])), "slh_chain_total": len(canonical(d1))}
    print(f"\nEvidence record size (JSON): {sizes}")
    timing = {name: {"stamps": len(v), "median_s": sorted(v)[len(v) // 2]} for name, v in stamp_seconds.items()}
    print(f"Stamp time (one checkpoint signature + 3 cosignatures, one core): "
          f"{ {k: round(v['median_s'], 3) for k, v in timing.items()} }")
    passed = sum(r["pass"] for r in rows)
    print(f"\n{passed}/{len(rows)} as expected")
    setup = {"data_object": "bundle_cube_done.json (canonical JSON)", "data_bytes": len(real),
             "logs": {t.name: {"alg": t.alg, "hash": t.hash_name} for t in logs},
             "steps": [{"kind": "initial", "log": tsa_a.name, "t": 100},
                       {"kind": "timestamp_renewal", "log": tsa_b.name, "t": 1500},
                       {"kind": "hash_renewal", "log": tsa_c.name, "t": 2500}],
             "late_renewal_t": 2200, "forgery_stamped_t": 1100, "witnesses_per_log": 3,
             "lattice_steps": [{"kind": "timestamp_renewal", "log": tsa_d.name, "t": 1500, "row": "R12"},
                               {"kind": "timestamp_renewal", "log": tsa_d.name, "t": 1900, "row": "R13"},
                               {"kind": "initial", "log": tsa_d.name, "t": 100, "row": "R14-R16"},
                               {"kind": "hash_renewal", "log": tsa_e.name, "t": 2500, "row": "R16"}],
             "backdated_claim_t": 50, "witness_rotation_t": 1800, "slh_backend": "Go 1.27 + CIRCL (poc/go/cmd/slhsvc)"}
    out = {"generated": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "environment": environment(), "setup": setup,
           "retired_at_scenario": RETIRED_AT, "lattice_break_scenario": LATTICE_BREAK, "rests_on": RESTS_ON,
           "quorum": QUORUM, "rows": rows, "sizes_bytes": sizes, "stamp_seconds": timing,
           "pending": "ASN.1 (RFC 4998) encoding of the steps; real clocks instead of logical time",
           "notes": "Logical time; retirement dates are scenario parameters. The data object is the real Ender-3 "
                    "bundle; forgeries use a stand-in device key. W9 is a stated limitation: an unpublished "
                    "witness-key theft is not detectable from the evidence record alone."}
    md = ["# RQ3: evidence renewal with witnessed PQ timestamps", "", out["notes"], "",
          f"Planned retirements (logical time): {RETIRED_AT}.", "",
          f"Lattice break: {LATTICE_BREAK}. A signature algorithm falls with its hash: {RESTS_ON}.", "",
          f"Quorum {QUORUM} of 3 witnesses per time-stamp log.", "",
          "| | Group | Check | Expected | Observed | Reason |", "|---|---|---|---|---|---|"]
    md += [f"| {r['id']} | {r['group']} | {r['check']} | {r['expected']}{' (limitation)' if r['limitation'] else ''} "
           f"| {r['observed']} | {r['detail']} |" for r in rows]
    md += ["", f"Evidence record sizes (JSON, bytes): {sizes}.", "",
           f"Stamp time per log (median seconds; one checkpoint signature and 3 cosignatures): "
           f"{ {k: round(v['median_s'], 3) for k, v in timing.items()} }.", "",
           f"**Pending:** {out['pending']}.", ""]
    stamp = time.strftime("%Y%m%d-%H%M%S")
    for name in (f"renewal_{stamp}", "renewal_latest"):
        (RESULTS / f"{name}.json").write_text(json.dumps(out, indent=1))
        (RESULTS / f"{name}.md").write_text("\n".join(md) + "\n")
    return 0 if passed == len(rows) else 1


if __name__ == "__main__":
    sys.exit(main())
