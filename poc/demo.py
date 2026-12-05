"""End-to-end post-quantum pipeline on the REAL bridge bundles, plus an attack
matrix. Every row states the expected outcome and the observed one; the run
fails (exit 1) if any row differs.

  Part A  Protect history: verify the original Ed25519 bundles, check them
          against the Fabric commitments, archive them in a PQ-signed log.
  Part B  New pipeline: hybrid-signed (Ed25519+ML-DSA-65) job statements,
          evidence sealed with HPKE ML-KEM-768+X25519, witnessed checkpoints,
          reputation recomputed by replay.
  Part C  Attacks (Q-day forgery, stripping, replay, rewrite, split view, ...).

Telemetry is the real Ender-3 data; the PQ keys are fresh for each run, so the
new signatures are re-attestations of that data, not original captures.
Customer ratings in Part B are SYNTHETIC and labelled so.

Run:  python3 poc/demo.py
"""
from __future__ import annotations

import copy
import json
import sys
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (Ed25519PrivateKey,
                                                               Ed25519PublicKey)

import pqlog
import seal
import sigs
from common import (REAL_BUNDLES, RESULTS, canonical, environment, load_bundle,
                    load_commitments, sha256_hex)

DEVICE_ALG = "Ed25519+ML-DSA-65"
rows: list[dict] = []


def row(rid: str, scenario: str, expected: str, observed: str, detail: str = ""):
    ok = expected == observed
    rows.append({"id": rid, "scenario": scenario, "expected": expected,
                 "observed": observed, "pass": ok, "detail": detail})
    mark = "ok " if ok else "XX "
    print(f"  {mark}{rid:4s} {scenario:62s} {observed:8s} {detail}")


def legacy_verify(bundle: dict) -> bool:
    """The v1 (CCNC) verifier: Ed25519 over canonical(payload)."""
    att = bundle["attestation"]
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(att["pubkey"])).verify(
            bytes.fromhex(att["signature"]), canonical(bundle["payload"]))
        return True
    except (InvalidSignature, ValueError):
        return False


def off_chain_hash(bundle: dict) -> str:
    return sha256_hex(canonical(bundle))


def job_statement(payload: dict, device_id: str, operator: str) -> dict:
    a = payload["assessment"]
    return {
        "type": "PRINT_JOB",
        "asset_id": payload["assetId"],
        "design_sha256": payload["design"]["gcode_sha256"],
        "device_id": device_id,
        "rated_actor": operator,
        "evidence_hash": sha256_hex(canonical(payload)),
        "assessment": {k: a[k] for k in ("quality", "delivery", "compliance", "rating_value")},
        "outcome": payload["outcome"],
        "window": payload["window"],
    }


def evidence_matches(payload: dict, statement: dict) -> bool:
    return (sha256_hex(canonical(payload)) == statement["evidence_hash"]
            and payload["assetId"] == statement["asset_id"]
            and payload["design"]["gcode_sha256"] == statement["design_sha256"])


def main() -> int:
    t0 = time.time()
    print("PQC-Manufacturing demo  (real Ender-3 bundles from ~/provenance-bridge)\n")

    # ---------------- keys and roles ----------------
    registrar = sigs.Signer.generate("Ed25519+ML-DSA-65")
    certifier = sigs.Signer.generate("Ed25519+ML-DSA-65")
    archivist = sigs.Signer.generate("ML-DSA-87")        # long-lived archive root
    log_key = sigs.Signer.generate("ML-DSA-44")          # C2SP recommends ML-DSA-44
    wit_keys = {n: sigs.Signer.generate("ML-DSA-44")
                for n in ("supplier-org", "customer-org", "auditor-org")}
    device = sigs.Signer.generate(DEVICE_ALG)
    operator = sigs.Signer.generate("Ed25519+ML-DSA-65")
    customer = sigs.Signer.generate("Ed25519+ML-DSA-65")
    auditor_box = seal.Recipient.generate("auditor-org", "hybrid-768")

    policy = pqlog.Policy(registrars={registrar.public.hex()},
                          certifiers={certifier.public.hex()},
                          archivists={archivist.public.hex()})
    ORIGIN = "pqcm.lab/am-provenance-log"
    log = pqlog.Log(ORIGIN, log_key, policy)
    witnesses = [pqlog.Witness(n, k, ORIGIN, log_key.alg, log_key.public)
                 for n, k in wit_keys.items()]
    auditor = pqlog.Auditor(ORIGIN, log_key.alg, log_key.public,
                            {n: (k.alg, k.public) for n, k in wit_keys.items()},
                            quorum=2, policy=policy)

    dev_id = pqlog.subject_id("device", device.public)
    op_id = pqlog.subject_id("actor", operator.public)
    cu_id = pqlog.subject_id("actor", customer.public)

    def enroll(role, s, org):
        return pqlog.make_entry({"type": "ENROLL", "role": role, "org": org,
                                 "subject_id": pqlog.subject_id(role, s.public),
                                 "alg": s.alg, "pub": s.public.hex()}, registrar)

    for e in (enroll("device", device, "PrintFarmMSP"),
              enroll("actor", operator, "PrintFarmMSP"),
              enroll("actor", customer, "CustomerMSP")):
        idx, why = log.submit(e)
        assert idx is not None, why

    # ---------------- Part A: protect history ----------------
    print("Part A  protect the existing Ed25519 records with a PQ archive")
    commitments = load_commitments()
    bundles = {n: load_bundle(n) for n in REAL_BUNDLES}
    for name, b in bundles.items():
        sig_ok = legacy_verify(b)
        och = off_chain_hash(b)
        rec = (commitments.get(name) or {}).get("recorded_offChainDataHash")
        ledger = "no value logged" if not rec else ("MATCH" if och.startswith(rec) else "MISMATCH")
        entry = pqlog.make_entry({
            "type": "ARCHIVE", "asset_id": b["payload"]["assetId"],
            "legacy": {"alg": b["attestation"]["alg"], "device_id": b["attestation"]["device_id"],
                       "pubkey": b["attestation"]["pubkey"],
                       "signature": b["attestation"]["signature"],
                       "off_chain_hash": och, "fabric_commitment": ledger},
        }, archivist)
        idx, why = log.submit(entry) if sig_ok else (None, "legacy signature invalid")
        row(f"A{len([r for r in rows if r['id'].startswith('A')]) + 1}",
            f"archive {name} (Ed25519 sig valid, Fabric commitment {ledger})",
            "ACCEPT", "ACCEPT" if idx is not None else "REJECT", och[:16])

    # ---------------- Part B: the new PQ pipeline ----------------
    print("\nPart B  hybrid-signed jobs, sealed evidence, witnessed log, replayed reputation")
    sealed, job_entries = {}, {}
    for name, b in bundles.items():
        p = b["payload"]
        log.submit(pqlog.make_entry({"type": "DESIGN_CERT", "asset_id": p["assetId"],
                                     "design_sha256": p["design"]["gcode_sha256"]}, certifier))
        st = job_statement(p, dev_id, op_id)
        entry = pqlog.make_entry(st, device)
        idx, why = log.submit(entry)
        job_entries[p["assetId"]] = (idx, entry)
        info = f"pqcm/evidence/v1|{p['assetId']}".encode()
        sealed[p["assetId"]] = seal.seal(canonical(p), auditor_box.public, "hybrid-768", info)
        row(f"B{len(job_entries)}", f"record PRINT_JOB {p['assetId']} "
            f"(rating {p['assessment']['rating_value']})", "ACCEPT",
            "ACCEPT" if idx is not None else "REJECT", why)

    # SYNTHETIC customer ratings (no real customer data exists).
    for asset, v in (("PART-CUBE-001", 0.9), ("PART-CUBE-002", 0.4)):
        e = pqlog.make_entry({"type": "RATING", "rater": cu_id, "ratee": op_id, "asset_id": asset,
                              "dimension": "quality", "value": v, "synthetic": True}, customer)
        idx, _ = log.submit(e)
        row(f"B{len(job_entries) + (1 if asset.endswith('1') else 2)}",
            f"customer rating on {asset} (SYNTHETIC value {v})", "ACCEPT",
            "ACCEPT" if idx is not None else "REJECT")

    now = int(time.time())
    cp1 = log.checkpoint()
    cos1 = [w.cosign(cp1, [], now)[0] for w in witnesses]
    acc, why = auditor.accept_checkpoint(cp1, cos1)
    row("B7", "auditor accepts checkpoint (quorum 2 of 3 ML-DSA-44 witnesses)",
        "ACCEPT", "ACCEPT" if acc else "REJECT", why)

    all_incl = all(auditor.check_inclusion(e, i, log.tree.inclusion_proof(i), cp1)
                   for i, e in job_entries.values())
    row("B8", "inclusion proofs verify for all 4 job statements", "ACCEPT",
        "ACCEPT" if all_incl else "REJECT",
        f"{len(log.tree.inclusion_proof(0)) * 32} B proof at size {len(log.tree)}")

    ok, why, replayed = auditor.replay(log.entries, cp1)
    same = replayed.reputation() == log.state.reputation()
    row("B9", "auditor replays the log: same root, same reputation", "ACCEPT",
        "ACCEPT" if ok and same else "REJECT", why)

    opened_ok = True
    for asset, ct in sealed.items():
        p = json.loads(auditor_box.open(ct, f"pqcm/evidence/v1|{asset}".encode()))
        opened_ok &= evidence_matches(p, job_entries[asset][1]["statement"])
    row("B10", "auditor opens sealed evidence; hashes match signed statements", "ACCEPT",
        "ACCEPT" if opened_ok else "REJECT", f"+{seal.overhead('hybrid-768')} B per bundle")

    # ---------------- Part C: attacks ----------------
    print("\nPart C  attacks")
    base_payload = bundles["bundle_cube_done.json"]["payload"]

    # C1 evidence tampering after sealing/opening
    p = json.loads(auditor_box.open(sealed["PART-CUBE-001"], b"pqcm/evidence/v1|PART-CUBE-001"))
    p["observed"]["samples"][5]["nozzle_c"] = 200.0
    row("C1", "edit one telemetry sample in the evidence", "REJECT",
        "ACCEPT" if evidence_matches(p, job_entries["PART-CUBE-001"][1]["statement"]) else "REJECT",
        "evidence hash != signed statement")

    # C2 inflate the signed assessment
    e = copy.deepcopy(job_entries["PART-CUBE-002"][1])
    e["statement"]["assessment"]["quality"] = 1.0
    e["statement"]["asset_id"] = "PART-CUBE-002-X"
    idx, why = log.submit(e)
    row("C2", "inflate quality in a signed job statement", "REJECT",
        "ACCEPT" if idx is not None else "REJECT", why)

    # C3 Q-day against the CURRENT (v1, Ed25519-only) pipeline: the attacker
    # holds the device's Ed25519 private key (what a CRQC recovers from the
    # public key). Stand-in key: the real device_key.pem is not touched.
    legacy_key = Ed25519PrivateKey.generate()
    legacy_pub = legacy_key.public_key().public_bytes_raw().hex()
    honest = copy.deepcopy(base_payload)
    honest["assetId"] = "PART-LEGACY-QDAY"
    honest_b = {"payload": honest, "attestation": {
        "alg": "Ed25519", "signed_field": "payload", "device_id": "DEV:standin",
        "pubkey": legacy_pub, "signature": legacy_key.sign(canonical(honest)).hex()}}
    log.submit(pqlog.make_entry({"type": "ARCHIVE", "asset_id": "PART-LEGACY-QDAY",
                                 "legacy": {"alg": "Ed25519", "device_id": "DEV:standin",
                                            "pubkey": legacy_pub,
                                            "signature": honest_b["attestation"]["signature"],
                                            "off_chain_hash": off_chain_hash(honest_b)}},
                                archivist))
    forged = copy.deepcopy(honest)
    forged["assessment"].update({"quality": 1.0, "rating_value": 1.0})
    forged_b = {"payload": forged, "attestation": dict(honest_b["attestation"],
                signature=legacy_key.sign(canonical(forged)).hex())}
    row("C3a", "Q-day: forged Ed25519 bundle vs the v1 verifier (today)", "ACCEPT",
        "ACCEPT" if legacy_verify(forged_b) else "REJECT", "classical sig alone is forgeable")
    archived = log.state.archived.get("PART-LEGACY-QDAY")
    row("C3b", "Q-day: same forgery vs PQ archive (anchored before Q-day)", "REJECT",
        "ACCEPT" if (legacy_verify(forged_b) and archived == off_chain_hash(forged_b)) else "REJECT",
        "hash not in ML-DSA-87 archive")

    # C4 Q-day against the hybrid device: attacker has the Ed25519 component.
    st = job_statement(dict(base_payload, assetId="PART-QDAY-HYBRID"), dev_id, op_id)
    log.submit(pqlog.make_entry({"type": "DESIGN_CERT", "asset_id": "PART-QDAY-HYBRID",
                                 "design_sha256": st["design_sha256"]}, certifier))
    st["assessment"]["quality"] = 1.0
    borrowed = bytes.fromhex(job_entries["PART-CUBE-001"][1]["sig"])[64:]
    for tag, pq_part in (("zero", None), ("borrowed", borrowed)):
        forged_sig = sigs.forge_component(DEVICE_ALG, device.component("Ed25519"),
                                          device.public, canonical(st),
                                          pqlog.CTX_STATEMENT, pq_part)
        e = {"statement": st, "signer": {"alg": DEVICE_ALG, "pub": device.public.hex()},
             "sig": forged_sig.hex()}
        idx, why = log.submit(e)
        row("C4" + ("a" if tag == "zero" else "b"),
            f"Q-day: hybrid forgery, valid Ed25519 + {tag} ML-DSA part", "REJECT",
            "ACCEPT" if idx is not None else "REJECT", why)

    # C5 stripping: present the Ed25519 component as a plain Ed25519 signature
    stripped = {"statement": job_entries["PART-CUBE-001"][1]["statement"],
                "signer": {"alg": "Ed25519", "pub": device.public[:32].hex()},
                "sig": job_entries["PART-CUBE-001"][1]["sig"][:128]}
    lax = pqlog.State(pqlog.Policy(policy.registrars, policy.certifiers,
                                   policy.archivists, require_pq=False))
    ok_sig = sigs.verify("Ed25519", device.public[:32], canonical(stripped["statement"]),
                         bytes.fromhex(stripped["sig"]), pqlog.CTX_STATEMENT)
    row("C5a", "strip ML-DSA, present Ed25519 part alone (sig check)", "REJECT",
        "ACCEPT" if ok_sig else "REJECT", "component signs the composite label")
    idx, why = log.submit(stripped)
    row("C5b", "Ed25519-only statement under require_pq policy", "REJECT",
        "ACCEPT" if idx is not None else "REJECT", why)

    # C6 replay of recorded evidence onto another asset; C7 exact resubmission
    rep = copy.deepcopy(job_entries["PART-CUBE-003"][1]["statement"])
    rep["asset_id"] = "PART-QDAY-HYBRID"
    idx, why = log.submit(pqlog.make_entry(rep, device))
    row("C6", "replay a recorded bundle onto another asset", "REJECT",
        "ACCEPT" if idx is not None else "REJECT", why)
    idx, why = log.submit(job_entries["PART-CUBE-003"][1])
    row("C7", "resubmit an already-recorded job entry", "REJECT",
        "ACCEPT" if idx is not None else "REJECT", why)

    # C8 unenrolled device; C9 revoked device
    rogue = sigs.Signer.generate(DEVICE_ALG)
    st8 = job_statement(dict(base_payload, assetId="PART-QDAY-HYBRID"),
                        pqlog.subject_id("device", rogue.public), op_id)
    idx, why = log.submit(pqlog.make_entry(st8, rogue))
    row("C8", "job signed by an unenrolled device", "REJECT",
        "ACCEPT" if idx is not None else "REJECT", why)
    dev2 = sigs.Signer.generate(DEVICE_ALG)
    d2 = pqlog.subject_id("device", dev2.public)
    log.submit(enroll("device", dev2, "PrintFarmMSP"))
    log.submit(pqlog.make_entry({"type": "REVOKE", "subject_id": d2}, registrar))
    idx, why = log.submit(pqlog.make_entry(
        job_statement(dict(base_payload, assetId="PART-QDAY-HYBRID"), d2, op_id), dev2))
    row("C9", "job signed by a revoked device", "REJECT",
        "ACCEPT" if idx is not None else "REJECT", why)

    # C10 design substitution while claiming compliance
    st10 = job_statement(dict(base_payload, assetId="PART-QDAY-HYBRID"), dev_id, op_id)
    st10["design_sha256"] = "00" * 32
    idx, why = log.submit(pqlog.make_entry(st10, device))
    row("C10", "claim compliance for a substituted design", "REJECT",
        "ACCEPT" if idx is not None else "REJECT", why)

    # C11 self-rating
    idx, why = log.submit(pqlog.make_entry(
        {"type": "RATING", "rater": op_id, "ratee": op_id, "asset_id": "PART-CUBE-001",
         "dimension": "quality", "value": 1.0}, operator))
    row("C11", "operator rates itself", "REJECT",
        "ACCEPT" if idx is not None else "REJECT", why)

    # Honest growth, then witnesses cosign the new size (consistency proof).
    cp2 = log.checkpoint()
    proof = log.tree.consistency_proof(int(cp1["body"].split("\n")[1]))
    cos2 = [w.cosign(cp2, proof, now + 1)[0] for w in witnesses]
    acc, why = auditor.accept_checkpoint(cp2, cos2)
    row("C12", "honest growth: witnesses cosign via consistency proof", "ACCEPT",
        "ACCEPT" if acc else "REJECT", why)

    # C13 operator rewrites history (changes one archived entry) and re-signs
    bad = pqlog.Log(ORIGIN, log_key, policy)
    bad.entries = copy.deepcopy(log.entries)
    bad.entries[3]["statement"]["legacy"]["off_chain_hash"] = "ff" * 32
    for e in bad.entries:
        bad.tree.append(pqlog.entry_bytes(e))
    for _ in range(2):
        bad.tree.append(b"padding")
    cp_bad = bad.checkpoint()
    _, old = pqlog.parse_body(cp2["body"])[:2]
    res = [w.cosign(cp_bad, bad.tree.consistency_proof(old), now + 2) for w in witnesses]
    acc, why = auditor.accept_checkpoint(cp_bad, [c for c, _ in res if c])
    row("C13", "operator rewrites one archived entry and re-signs", "REJECT",
        "ACCEPT" if acc else "REJECT", res[0][1])

    # C14 split view: two signed checkpoints of the same size, different roots
    fork = pqlog.Log(ORIGIN, log_key, policy)
    for e in bad.entries:
        fork.tree.append(pqlog.entry_bytes(e))
    cp_fork = fork.checkpoint(int(cp2["body"].split("\n")[1]))
    row("C14", "split view: same size, two roots, both log-signed", "DETECTED",
        "DETECTED" if pqlog.equivocation(cp2, cp_fork, log_key.alg, log_key.public) else "MISSED",
        "the pair is a transferable proof of misbehaviour")

    # C15 operator claims a better score than its log supports
    ok, _, replayed = auditor.replay(log.entries, cp2)
    true_q = replayed.reputation()[op_id]["quality"]
    claimed = dict(log.state.reputation()[op_id], quality=0.99)
    row("C15", "operator publishes an inflated reputation score", "DETECTED",
        "DETECTED" if claimed["quality"] != true_q else "MISSED",
        f"replay gives {true_q:.4f}, claim 0.99")

    # C16 operator hides an entry when serving the log
    hidden = log.entries[:5] + log.entries[6:]
    ok, why, _ = auditor.replay(hidden, cp2)
    row("C16", "operator omits one entry when serving the log", "REJECT",
        "ACCEPT" if ok else "REJECT", why)

    # C17-C19 sealed evidence
    ct = sealed["PART-CUBE-001"]
    other = seal.Recipient.generate("eavesdropper", "hybrid-768")
    for rid, label, fn in (
            ("C17", "open sealed evidence with another key", lambda: other.open(ct, b"pqcm/evidence/v1|PART-CUBE-001")),
            ("C18", "flip one ciphertext bit", lambda: auditor_box.open(ct[:-1] + bytes([ct[-1] ^ 1]), b"pqcm/evidence/v1|PART-CUBE-001")),
            ("C19", "relabel sealed evidence to another asset", lambda: auditor_box.open(ct, b"pqcm/evidence/v1|PART-CUBE-002"))):
        try:
            fn()
            obs = "ACCEPT"
        except Exception:
            obs = "REJECT"
        row(rid, label, "REJECT", obs)

    # ---------------- summary ----------------
    rep = replayed.reputation()
    print("\nReputation recomputed by the auditor from the log (Beta mean):")
    for actor, dims in rep.items():
        who = {op_id: "operator", cu_id: "customer"}.get(actor, actor)
        print(f"  {who:9s} {actor}  " + "  ".join(f"{d}={v:.4f}" for d, v in dims.items()))

    passed = sum(r["pass"] for r in rows)
    print(f"\n{passed}/{len(rows)} rows as expected; log size {len(log.tree)}; "
          f"{time.time() - t0:.2f} s")
    out = {"generated": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "environment": environment(),
           "device_alg": DEVICE_ALG, "log_alg": log_key.alg, "witness_alg": "ML-DSA-44",
           "archive_alg": archivist.alg, "seal_suite": "hybrid-768", "quorum": "2 of 3",
           "log_size": len(log.tree), "rows": rows, "reputation_replayed": rep,
           "note": "Real Ender-3 telemetry re-attested under fresh PQ keys; customer "
                   "ratings synthetic; Q-day modelled as possession of the classical key."}
    RESULTS.mkdir(exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    for p in (RESULTS / f"demo_{stamp}.json", RESULTS / "demo_latest.json"):
        p.write_text(json.dumps(out, indent=1))
    return 0 if passed == len(rows) else 1


if __name__ == "__main__":
    sys.exit(main())
