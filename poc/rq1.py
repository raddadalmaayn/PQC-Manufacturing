"""RQ1, in-process part: what a PQ-signed database, a hash-chained ledger
database and a witnessed PQ log each guarantee against a dishonest OPERATOR,
what censorship does to reputation, and what each history check costs.

Arms (all enforce the same admission rules, pqlog.State):
  signed-db       PQ-signed rows in SQLite
  ledger-db       + hash chain and ML-DSA-signed digests
  log             witnessed PQ log: ML-DSA-44 checkpoints, 2-of-3 witnesses,
                  readers require fresh cosignatures (max age MAX_AGE)
  log+receipts    + signed inclusion promises (censorship rows)
  multi-log       ratings also go to a log run by the customer org (censorship rows)
Readers: "kept" read the history earlier and kept the digest / checkpoint;
"new" arrive later with nothing (a customer checking a part years from now).
Fabric arms (Raft, BFT, PQ anchoring) run on the testbed: listed PENDING.

Outcomes: ACCEPTED (honest control), DETECTED, UNDETECTED, PROVEN (anyone
can check the evidence), UNPROVABLE (the victim knows but holds nothing
signed), COUNTED (the censored rating still counts), CLEARED (no false
accusation), PENDING.

Real: the four Ender-3 jobs (re-attested under fresh PQ keys). SYNTHETIC:
every customer rating, and the seeded rating stream of the impact study.
Time is logical (integers), not wall clock.

Run:  python3 poc/rq1.py
"""
from __future__ import annotations

import copy
import json
import random
import statistics
import sys
import time

import dbarms
import fabric_block
import pqlog
import sigs
from common import REAL_BUNDLES, RESULTS, environment, load_bundle
from demo import job_statement
from merkle import MerkleTree, verify_consistency, verify_inclusion

DEVICE_ALG = "Ed25519+ML-DSA-65"
ORIGIN = "pqcm.lab/rq1-log"
MAX_AGE = 50
WARMUP = 100      # impact study: ignore the first ratings, where one rating moves the mean a lot
NOW = 310


# ---------------------------------------------------------------------------
# Scenario: real jobs, synthetic ratings, three snapshots H15 / H18 / H20
# ---------------------------------------------------------------------------
class World:
    def __init__(self):
        g = sigs.Signer.generate
        self.registrar, self.certifier = g("Ed25519+ML-DSA-65"), g("Ed25519+ML-DSA-65")
        self.device, self.operator = g(DEVICE_ALG), g("Ed25519+ML-DSA-65")
        self.customers = [g("Ed25519+ML-DSA-65") for _ in range(3)]
        self.log_key, self.db_key = g("ML-DSA-44"), g("ML-DSA-44")
        self.wit_keys = {n: g("ML-DSA-44") for n in ("supplier-org", "customer-org", "auditor-org")}
        self.policy = pqlog.Policy({self.registrar.public.hex()}, {self.certifier.public.hex()}, set())
        sid = pqlog.subject_id
        self.dev_id, self.op_id = sid("device", self.device.public), sid("actor", self.operator.public)
        self.cu_ids = [sid("actor", c.public) for c in self.customers]

        base = [self._enroll("device", self.device), self._enroll("actor", self.operator)]
        base += [self._enroll("actor", c) for c in self.customers]
        for name in REAL_BUNDLES:
            p = load_bundle(name)["payload"]
            base.append(pqlog.make_entry({"type": "DESIGN_CERT", "asset_id": p["assetId"],
                                          "design_sha256": p["design"]["gcode_sha256"]}, self.certifier))
            base.append(pqlog.make_entry(job_statement(p, self.dev_id, self.op_id), self.device))
        r = self.rating
        self.R = {"R1": r(0, "PART-CUBE-001", 0.90), "R2": r(1, "PART-CUBE-002", 0.20),
                  "R3": r(2, "PART-BRACKET-001", 0.80), "R4": r(0, "PART-CUBE-003", 0.30),
                  "R5": r(1, "PART-BRACKET-001", 0.85), "R6": r(2, "PART-CUBE-002", 0.15),
                  "R7": r(0, "PART-CUBE-001", 0.90), "R8": r(1, "PART-CUBE-001", 0.95)}
        self.h15 = base + [self.R["R1"], self.R["R2"]]            # R2 negative, index 14
        self.h18 = self.h15 + [self.R[k] for k in ("R3", "R4", "R5")]  # R4 negative, index 16
        self.h20 = self.h18 + [self.R["R6"], self.R["R7"]]       # R6 negative, index 18
        # R8 is genuine but held back by the operator (used to pad a forked view).

    def _enroll(self, role, s):
        return pqlog.make_entry({"type": "ENROLL", "role": role, "subject_id": pqlog.subject_id(role, s.public),
                                 "alg": s.alg, "pub": s.public.hex()}, self.registrar)

    def rating(self, ci, asset, value):
        return pqlog.make_entry({"type": "RATING", "rater": self.cu_ids[ci], "ratee": self.op_id,
                                 "asset_id": asset, "dimension": "quality", "value": value,
                                 "synthetic": True}, self.customers[ci])

    def quality(self, st: pqlog.State | None) -> float | None:
        if st is None:
            return None
        return st.reputation().get(self.op_id, {}).get("quality")

    def honest_quality(self, entries) -> float:
        st = pqlog.State(self.policy)
        for e in entries:
            st.apply(e)
        return self.quality(st)


def edited(entry: dict, value: float) -> dict:
    e = copy.deepcopy(entry)
    e["statement"]["value"] = value       # signature left as it was
    return e


def without(entries: list[dict], *drop: dict) -> list[dict]:
    hs = {pqlog.entry_hash(d) for d in drop}
    return [e for e in entries if pqlog.entry_hash(e) not in hs]


# ---------------------------------------------------------------------------
# Log helpers: honest publication, a dishonest operator's view, a reader
# ---------------------------------------------------------------------------
def tree_of(entries):
    t = MerkleTree()
    for e in entries:
        t.append(pqlog.entry_bytes(e))
    return t


def publish(w: World, tree: MerkleTree, witnesses, t: int):
    size = len(tree)
    body = pqlog.checkpoint_body(ORIGIN, size, tree.root(size))
    cp = {"body": body, "alg": w.log_key.alg,
          "sig": w.log_key.sign(body.encode(), pqlog.CTX_CHECKPOINT).hex()}
    cos, refusals = [], []
    for wi in witnesses:
        proof = tree.consistency_proof(wi.size, size) if (wi.root is not None and wi.size <= size) else []
        c, why = wi.cosign(cp, proof, t)
        (cos.append(c) if c else refusals.append(why))
    return cp, cos, refusals


class LogReader:
    def __init__(self, w: World, auditor: pqlog.Auditor):
        self.w, self.aud, self.held = w, auditor, None

    def read(self, entries, cp, cosigs, proof, now):
        fresh = [c for c in cosigs if c["time"] >= now - MAX_AGE]
        ok, why = self.aud.accept_checkpoint(cp, fresh)
        if not ok:
            return False, f"{why} (fresh within {MAX_AGE})", None
        _, size, root = pqlog.parse_body(cp["body"])
        if self.held:
            n, r = self.held
            if size < n:
                return False, f"rollback: size {size} < {n} seen earlier", None
            if not verify_consistency(n, size, r, root, proof):
                return False, "not consistent with an earlier checkpoint", None
        ok, why, st = self.aud.replay(entries, cp)
        if not ok:
            return False, why, st
        self.held = (size, root)
        return True, why, st


def log_setup(w: World, readers: int = 2):
    witnesses = [pqlog.Witness(n, k, ORIGIN, w.log_key.alg, w.log_key.public) for n, k in w.wit_keys.items()]
    auditor = pqlog.Auditor(ORIGIN, w.log_key.alg, w.log_key.public,
                            {n: (k.alg, k.public) for n, k in w.wit_keys.items()}, 2, w.policy)
    kept = [LogReader(w, auditor) for _ in range(readers)]
    cps = {}
    t15, t18, t20 = tree_of(w.h15), tree_of(w.h18), tree_of(w.h20)
    cps[15] = publish(w, t15, witnesses, 100)
    for r in kept:
        assert r.read(w.h15, cps[15][0], cps[15][1], [], 105)[0]
    cps[18] = publish(w, t18, witnesses, 200)
    for r in kept:
        assert r.read(w.h18, cps[18][0], cps[18][1], t18.consistency_proof(15), 205)[0]
    cps[20] = publish(w, t20, witnesses, 300)
    return witnesses, auditor, kept, cps, t20


# ---------------------------------------------------------------------------
# Part 1: operator attacks on stored history
# ---------------------------------------------------------------------------
ATTACKS = {
    "O0": "honest operator (control)",
    "O1": "edit a stored negative rating (signature left as is)",
    "O2": "delete a negative rating read earlier; re-sign",
    "O3": "roll back to an earlier state (drops 2 negative ratings)",
    "O4": "split view: a second reader gets a fork without the newest negative",
    "O5": "hide a negative rating when serving; honest digest/checkpoint kept",
}
ARMS_OP = ["signed-db", "ledger-db kept", "ledger-db new", "ledger-db anchored", "log kept", "log new"]
EXPECTED_OP = {
    "O0": ["ACCEPTED"] * 6,
    "O1": ["DETECTED"] * 6,        # every reader stops at the edited entry's own signature
    "O2": ["UNDETECTED", "DETECTED", "UNDETECTED", "DETECTED", "DETECTED", "DETECTED"],
    "O3": ["UNDETECTED", "DETECTED", "UNDETECTED", "DETECTED", "DETECTED", "DETECTED"],
    "O4": ["UNDETECTED", "UNDETECTED", "UNDETECTED", "PROVEN", "PROVEN", "PROVEN"],
    "O5": ["UNDETECTED", "DETECTED", "DETECTED", "DETECTED", "DETECTED", "DETECTED"],
}


def classify(attack, ok, proven=False):
    if attack == "O0":
        return "ACCEPTED" if ok else "FALSE-ALARM"
    if ok:
        return "UNDETECTED"
    return "PROVEN" if proven else "DETECTED"


def run_signed_db(w: World, attack: str):
    db = dbarms.SignedDB(w.policy)
    for e in w.h20:
        assert db.submit(e)[0]
    R2, R6 = 15, 19                                    # sqlite seq = index + 1
    if attack == "O1":
        db.db.execute("UPDATE rows SET entry = ? WHERE seq = ?",
                      (pqlog.entry_bytes(edited(w.R["R2"], 0.95)).decode(), R2))
        view = db.serve()
    elif attack == "O2":
        db.db.execute("DELETE FROM rows WHERE seq = ?", (R2,))
        view = db.serve()
    elif attack == "O3":
        db.db.execute("DELETE FROM rows WHERE seq > 15")
        view = db.serve()
    elif attack == "O4":
        view = db.serve(f"seq != {R6}") + [w.R["R8"]]
    elif attack == "O5":
        view = db.serve(f"seq != {R6}")
    else:
        view = db.serve()
    ok, why, st = dbarms.SignedDBReader(w.policy).read(view)
    return [(classify(attack, ok), why, w.quality(st) if ok else None)]


def run_ledger_db(w: World, attack: str):
    db = dbarms.LedgerDB(w.policy, "pqcm.lab/rq1-db", w.db_key)
    mk = lambda: dbarms.LedgerReader(w.policy, "pqcm.lab/rq1-db", w.db_key.alg, w.db_key.public)
    kx, ky = mk(), mk()
    for e in w.h18:
        assert db.submit(e)[0]
    for r in (kx, ky):
        assert r.read(db.serve(), db.digest())[0]
    anchors = [db.digest()]                                   # published to external append-only storage
    for e in w.h20[18:]:
        assert db.submit(e)[0]
    honest_rows, honest_digest = db.serve(), db.digest()
    anchors.append(honest_digest)
    mka = lambda: dbarms.AnchoredLedgerReader(w.policy, "pqcm.lab/rq1-db", w.db_key.alg, w.db_key.public)

    def anchored(view, dig):
        ok, why, st, proven = mka().read_anchored(view, dig, anchors)
        return (classify(attack, ok, proven), why, w.quality(st) if ok else None)
    R2, R6 = 15, 19
    if attack == "O1":
        db.db.execute("UPDATE rows SET entry = ? WHERE seq = ?",
                      (pqlog.entry_bytes(edited(w.R["R2"], 0.95)).decode(), R2))
        db.rebuild_chain()
        view, dig = db.serve(), db.digest()
    elif attack == "O2":
        db.db.execute("DELETE FROM rows WHERE seq = ?", (R2,))
        db.rebuild_chain()
        view, dig = db.serve(), db.digest()
    elif attack == "O3":
        db.db.execute("DELETE FROM rows WHERE seq > 15")
        db.rebuild_chain()
        view, dig = db.serve(), db.digest()
    elif attack == "O4":
        assert kx.read(honest_rows, honest_digest)[0]          # X sees the honest view
        view = db.serve(f"seq != {R6}") + [w.R["R8"]]
        dig = db.digest(view)
        conflict = dbarms.same_count_conflict(honest_digest, dig, w.db_key.alg, w.db_key.public)
        ok, why, st = ky.read(view, dig)
        okn, whyn, stn = mk().read(view, dig)
        note = " (provable only if readers exchanged digests)" if conflict else ""
        return [(classify(attack, ok), why + note, w.quality(st) if ok else None),
                (classify(attack, okn), whyn + note, w.quality(stn) if okn else None),
                anchored(view, dig)]
    elif attack == "O5":
        view, dig = db.serve(f"seq != {R6}"), honest_digest
    else:
        view, dig = honest_rows, honest_digest
    out = []
    for r in (kx, mk()):
        ok, why, st = r.read(view, dig)
        out.append((classify(attack, ok), why, w.quality(st) if ok else None))
    return out + [anchored(view, dig)]


def anchoring_window(w: World):
    """The anchored ledger database's exposure window: delete an entry newer than the last anchored digest, re-sign,
    and serve the result to a new reader that holds every anchored digest."""
    db = dbarms.LedgerDB(w.policy, "pqcm.lab/rq1-db", w.db_key)
    for e in w.h18:
        assert db.submit(e)[0]
    anchors = [db.digest()]                                   # last anchor before R7 and R6 arrive
    for e in w.h20[18:]:
        assert db.submit(e)[0]
    db.db.execute("DELETE FROM rows WHERE seq = 19")          # R6, the newest negative rating
    db.rebuild_chain()
    r = dbarms.AnchoredLedgerReader(w.policy, "pqcm.lab/rq1-db", w.db_key.alg, w.db_key.public)
    ok, why, st, _ = r.read_anchored(db.serve(), db.digest(), anchors)
    return ok, why, w.quality(st) if ok else None


# ---------------------------------------------------------------------------
# Fabric under the same attacks: Fabric-format blocks (header bytes, header and data hashes as Fabric computes
# them), one transaction per block, ECDSA-signed by a test orderer key. The attacker is the rated supplier's
# peer, which serves blocks to readers; for the split view (O4) the orderer itself equivocates, since only an
# orderer can sign a fork. Three reader policies: trust one peer; cross-check another organization's peer;
# check the post-quantum anchors of Section 5.5.
# ---------------------------------------------------------------------------
from cryptography.hazmat.primitives import hashes as _hashes                    # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec as _ec                  # noqa: E402
from cryptography.exceptions import InvalidSignature as _InvalidSignature        # noqa: E402

FAB_SIGHDR = b"pqcm-test-orderer\x00"
ARMS_FAB = ["fabric one peer", "fabric two orgs", "fabric anchored"]
EXPECTED_FAB = {
    "O0": ["ACCEPTED"] * 3,
    "O1": ["DETECTED"] * 3,
    "O2": ["DETECTED"] * 3,
    "O3": ["UNDETECTED", "DETECTED", "DETECTED"],
    "O4": ["UNDETECTED", "PROVEN", "DETECTED"],
    "O5": ["DETECTED"] * 3,
    "O5f": ["UNDETECTED", "DETECTED", "UNDETECTED"],
}
FAB_EXTRA = {"O5f": "hide a negative rating by flagging its transaction invalid (peer metadata, not orderer-signed)"}


def fabric_chain(entries, key, start=None):
    blocks, prev = (list(start) if start else []), (fabric_block.header_hash(*start[-1]["hdr"]) if start else b"")
    for e in entries:
        n = len(blocks)
        env = [pqlog.entry_bytes(e)]
        dh = fabric_block.data_hash(env)
        sig = key.sign(FAB_SIGHDR + fabric_block.header_bytes(n, prev, dh), _ec.ECDSA(_hashes.SHA256()))
        blocks.append({"hdr": (n, prev, dh), "env": env, "sig": sig, "flags": [0] * len(env)})
        prev = fabric_block.header_hash(n, prev, dh)
    return blocks


def fabric_verify(w: World, blocks, pub):
    """What a block-reading client checks: orderer signature over the header, data hash, previous-hash link;
    then it replays the transactions the peer marks valid under the shared admission rules. The validation
    flags (TRANSACTIONS_FILTER) are written by the committing peer and are not covered by the orderer's
    signature, so the reader takes them from the peer that serves the block."""
    st = pqlog.State(w.policy)
    prev = b""
    for b in blocks:
        n, bprev, dh = b["hdr"]
        try:
            pub.verify(b["sig"], FAB_SIGHDR + fabric_block.header_bytes(n, bprev, dh), _ec.ECDSA(_hashes.SHA256()))
        except _InvalidSignature:
            return False, f"block {n}: orderer signature does not verify", st
        if fabric_block.data_hash(b["env"]) != dh:
            return False, f"block {n}: data hash does not match the transactions", st
        if bprev != prev:
            return False, f"block {n}: previous hash does not link", st
        prev = fabric_block.header_hash(n, bprev, dh)
        for env, flag in zip(b["env"], b["flags"]):
            if flag:
                continue
            ok, why = st.apply(json.loads(env))
            if not ok:
                return False, f"block {n}: {why}", st
    return True, f"{len(blocks)} blocks verify", st


def run_fabric(w: World, attack: str):
    key = _ec.generate_private_key(_ec.SECP256R1())
    pub = key.public_key()
    honest = fabric_chain(w.h20, key)                         # what every honest organization's peer holds
    anchors = {17: fabric_block.header_hash(*honest[17]["hdr"]), 19: fabric_block.header_hash(*honest[19]["hdr"])}
    i_r2, i_r6 = w.h20.index(w.R["R2"]), w.h20.index(w.R["R6"])
    view = [dict(b) for b in honest]
    if attack == "O1":                                        # edit a stored transaction, header kept
        view[i_r2] = dict(view[i_r2], env=[pqlog.entry_bytes(edited(w.R["R2"], 0.95))])
    elif attack == "O2":                                      # delete the block that holds R2
        view = view[:i_r2] + view[i_r2 + 1:]
    elif attack == "O3":                                      # roll back: serve an earlier, shorter chain
        view = view[:15]
    elif attack == "O4":                                      # the orderer signs a fork without R6, plus R8
        view = fabric_chain([w.R["R7"], w.R["R8"]], key, start=honest[:i_r6])
    elif attack == "O5":                                      # hide R6's transaction, signed header kept
        view[i_r6] = dict(view[i_r6], env=[])
    elif attack == "O5f":                                     # same, by flagging R6's transaction invalid
        view[i_r6] = dict(view[i_r6], flags=[11])             # 11 = MVCC_READ_CONFLICT
    out = []
    ok, why, st = fabric_verify(w, view, pub)                 # 1: trust one peer
    out.append((classify(attack, ok), why, w.quality(st) if ok else None))
    if ok:                                                    # 2: cross-check another organization's peer
        if len(view) < len(honest):
            out.append((classify(attack, False), f"served {len(view)} blocks, another organization's peer holds "
                                                  f"{len(honest)}", None))
        else:
            fork = next((n for n in range(len(view)) if view[n]["hdr"] != honest[n]["hdr"]), None)
            flagdiff = next((n for n in range(len(view)) if view[n]["flags"] != honest[n]["flags"]), None)
            if fork is None and flagdiff is not None:
                out.append((classify(attack, False), f"block {flagdiff}: validation flags differ from another "
                                                     f"organization's peer", None))
            elif fork is None:
                out.append((classify(attack, True), "matches another organization's peer", w.quality(st)))
            else:
                out.append((classify(attack, False, proven=True),
                            f"block {fork}: two orderer-signed blocks at the same height (fork, provable)", None))
    else:
        out.append((classify(attack, False), why, None))
    if ok:                                                    # 3: check the post-quantum anchors
        bad = next((f"block {n}: {'missing' if n >= len(view) else 'header hash differs from its anchor'}"
                    for n, h in sorted(anchors.items())
                    if n >= len(view) or fabric_block.header_hash(*view[n]["hdr"]) != h), None)
        out.append((classify(attack, bad is None), bad or "matches every anchor", w.quality(st) if bad is None else None))
    else:
        out.append((classify(attack, False), why, None))
    return out


def run_log(w: World, attack: str):
    witnesses, auditor, (kx, ky), cps, t20 = log_setup(w)
    cp20, cos20, _ = cps[20]
    new = LogReader(w, auditor)

    def both(view, cp, cos, tree_for_proof, proven=False):
        out = []
        for r, held in ((ky if attack == "O4" else kx, True), (new, False)):
            proof = []
            if held and r.held and tree_for_proof is not None and r.held[0] <= len(tree_for_proof):
                proof = tree_for_proof.consistency_proof(r.held[0], int(cp["body"].split("\n")[1])) \
                    if int(cp["body"].split("\n")[1]) >= r.held[0] else []
            ok, why, st = r.read(view, cp, cos, proof, NOW)
            out.append((classify(attack, ok, proven and not ok), why, w.quality(st) if ok else None))
        return out

    if attack == "O0":
        return both(w.h20, cp20, cos20, t20)
    if attack == "O1":
        view = [edited(e, 0.95) if e is w.R["R2"] else e for e in w.h20]
        cp, cos, refusals = publish(w, tree_of(view), witnesses, NOW)
        return [(a, f"{b}; witnesses: {refusals[0] if refusals else 'none refused'}", q)
                for a, b, q in both(view, cp, cos, tree_of(view))]
    if attack == "O2":
        view = without(w.h20, w.R["R2"])
        cp, cos, refusals = publish(w, tree_of(view), witnesses, NOW)
        return [(a, f"{b}; witnesses: {refusals[0] if refusals else 'none refused'}", q)
                for a, b, q in both(view, cp, cos, tree_of(view))]
    if attack == "O3":
        # Best rollback: replay the authentic, cosigned checkpoint at size 15.
        cp15, cos15, _ = cps[15]
        return both(w.h15, cp15, cos15, None)
    if attack == "O4":
        view = without(w.h20, w.R["R6"]) + [w.R["R8"]]
        cp, cos, refusals = publish(w, tree_of(view), witnesses, NOW)
        proven = pqlog.equivocation(cp20, cp, w.log_key.alg, w.log_key.public)
        assert kx.read(w.h20, cp20, cos20, t20.consistency_proof(18), NOW)[0]
        return both(view, cp, cos, tree_of(view), proven=proven)
    if attack == "O5":
        view = without(w.h20, w.R["R6"])
        return both(view, cp20, cos20, t20)
    raise ValueError(attack)


# ---------------------------------------------------------------------------
# Part 2: censorship at submission time
# ---------------------------------------------------------------------------
CENSOR = {
    "K0": "honest inclusion before the deadline (control)",
    "K1": "operator refuses the negative rating outright",
    "K2": "operator issues a receipt, then drops the rating",
    "K3": "operator includes the rating after the deadline",
}
ARMS_K = ["signed-db", "ledger-db", "log", "log+receipts", "multi-log"]
EXPECTED_K = {
    "K0": ["n/a", "n/a", "n/a", "CLEARED", "COUNTED"],
    "K1": ["UNPROVABLE", "UNPROVABLE", "UNPROVABLE", "UNPROVABLE", "COUNTED"],
    "K2": ["UNPROVABLE", "UNPROVABLE", "UNPROVABLE", "PROVEN", "COUNTED"],
    "K3": ["UNPROVABLE", "UNPROVABLE", "UNPROVABLE", "PROVEN", "COUNTED"],
}


def run_receipts(w: World, case: str):
    log = pqlog.Log(ORIGIN, w.log_key, w.policy)
    for e in w.h18:
        assert log.submit(e)[0] is not None
    neg = w.R["R6"]
    alg, pub = w.log_key.alg, w.log_key.public
    if case == "K1":
        return "UNPROVABLE", "no receipt issued; the customer holds nothing signed"
    receipt = log.receipt(neg, now=250, mmd=20)               # deadline 270
    if case == "K0":
        log.submit(neg)
        ok, why = pqlog.censorship_proven(receipt, log.tcheckpoint(300), log.entries, alg, pub)
        return ("PROVEN" if ok else "CLEARED"), why
    if case == "K2":
        log.submit(w.R["R7"])                                  # log keeps growing without R6
        ok, why = pqlog.censorship_proven(receipt, log.tcheckpoint(300), log.entries, alg, pub)
        return ("PROVEN" if ok else "NOT PROVEN"), why
    # K3: late inclusion. The checkpoint at t=280 lacks it; one at t=330 has it.
    tcp280 = log.tcheckpoint(280)
    entries280 = list(log.entries)
    log.submit(neg)
    late_ok, _ = pqlog.censorship_proven(receipt, log.tcheckpoint(330), log.entries, alg, pub)
    ok, why = pqlog.censorship_proven(receipt, tcp280, entries280, alg, pub)
    return ("PROVEN" if ok else "NOT PROVEN"), f"{why} (t=280); after late inclusion at t=330 a proof {'still' if late_ok else 'no longer'} verifies there"


def run_multilog(w: World):
    """Log A run by the rated operator (drops the rating), log B by the
    customer org (honest). Both replayed under witness quorum; a rating
    counts if either log admitted it."""
    def mk(origin):
        ws = [pqlog.Witness(n, k, origin, w.log_key.alg, w.log_key.public) for n, k in w.wit_keys.items()]
        aud = pqlog.Auditor(origin, w.log_key.alg, w.log_key.public,
                            {n: (k.alg, k.public) for n, k in w.wit_keys.items()}, 2, w.policy)
        return pqlog.Log(origin, w.log_key, w.policy), ws, aud
    (la, wa, aa), (lb, wb, ab) = mk("pqcm.lab/operator-log"), mk("pqcm.lab/customer-log")
    for e in w.h18 + [w.R["R7"]]:
        la.submit(e)
        lb.submit(e)
    lb.submit(w.R["R6"])                                       # A silently drops it
    states = []
    for log, ws, aud in ((la, wa, aa), (lb, wb, ab)):
        cp = log.checkpoint()
        cos = [x.cosign(cp, [], NOW)[0] for x in ws]
        assert aud.accept_checkpoint(cp, cos)[0]
        ok, why, st = aud.replay(log.entries, cp)
        assert ok, why
        states.append(st)
    merged = pqlog.merged_reputation(states)
    counted = pqlog.entry_hash(w.R["R6"]) in {h for s in states for h in s.effects}
    missing_in_a = pqlog.entry_hash(w.R["R6"]) not in states[0].effects
    return ("COUNTED" if counted else "LOST"), \
        f"counted via the customer log; operator log is missing it: {missing_in_a}", \
        merged.get(w.op_id, {}).get("quality")


# ---------------------------------------------------------------------------
# Part 3: what censorship does to reputation (SYNTHETIC seeded stream)
# ---------------------------------------------------------------------------
def beta_mean(vals, prior=(1.0, 1.0)):
    return (prior[0] + sum(vals)) / (prior[0] + prior[1] + len(vals))


def censorship_impact(n=400, seed=20261203, gate=0.75):
    rng = random.Random(seed)
    vals = [rng.betavariate(7, 3) for _ in range(n)]      # true mean 0.7
    honest = beta_mean(vals)
    drops = []
    for t in (0.4, 0.5, 0.6, 0.7):
        kept = [v for v in vals if v >= t]
        m = beta_mean(kept)
        drops.append({"drop_below": t, "dropped_share": round(1 - len(kept) / n, 4),
                      "score": round(m, 4), "inflation": round(m - honest, 4),
                      "passes_gate": m >= gate})
    delays = []
    for d in (25, 100):
        order, pending = [], []
        for i, v in enumerate(vals):
            if v < 0.5:
                pending.append((i + d, v))
            else:
                order.append(v)
            while pending and pending[0][0] <= i:
                order.append(pending.pop(0)[1])
        order += [v for _, v in pending]
        gaps = [beta_mean(order[:k]) - beta_mean(vals[:k]) for k in range(WARMUP, n + 1)]
        delays.append({"delay_ratings": d, "max_inflation": round(max(gaps), 4),
                       "mean_inflation": round(statistics.mean(gaps), 4),
                       "after_first_ratings": WARMUP})
    return {"n": n, "seed": seed, "distribution": "Beta(7,3), SYNTHETIC", "honest_score": round(honest, 4),
            "honest_passes_gate": honest >= gate, "illustrative_gate": gate,
            "drop": drops, "delay": delays}


# Sensitivity: the same thresholds and delays on other SYNTHETIC supplier profiles, so the gate-crossing
# result does not rest on one distribution. Each profile draws its own n ratings from the same seed.
PROFILES = [
    ("Beta(7,3)", "baseline", lambda r: r.betavariate(7, 3)),
    ("Beta(5,5)", "mediocre", lambda r: r.betavariate(5, 5)),
    ("0.75 Beta(8,2) + 0.25 Beta(2,8)", "bimodal", lambda r: r.betavariate(8, 2) if r.random() < 0.75 else r.betavariate(2, 8)),
    ("Beta(12,3)", "strong", lambda r: r.betavariate(12, 3)),
]


def min_share_to_pass(vals, gate):
    """Smallest share of ratings an operator must suppress, lowest first, for the score to reach the gate."""
    s = sorted(vals)
    for k in range(len(s)):
        if beta_mean(s[k:]) >= gate:
            return k / len(s)
    return None


def censorship_sensitivity(n=400, seed=20261203, gate=0.75):
    out = []
    for dist, name, draw in PROFILES:
        rng = random.Random(seed)
        vals = [draw(rng) for _ in range(n)]
        honest = beta_mean(vals)
        row = {"profile": name, "distribution": dist + ", SYNTHETIC", "sample_mean": round(statistics.mean(vals), 4),
               "honest_score": round(honest, 4), "honest_passes_gate": honest >= gate,
               "min_share_to_pass_gate": min_share_to_pass(vals, gate), "drop": [], "delay": []}
        for t in (0.4, 0.5, 0.6, 0.7):
            kept = [v for v in vals if v >= t]
            m = beta_mean(kept)
            row["drop"].append({"drop_below": t, "dropped_share": round(1 - len(kept) / n, 4), "score": round(m, 4),
                                "inflation": round(m - honest, 4), "passes_gate": m >= gate})
        for d in (25, 100):
            order, pending = [], []
            for i, v in enumerate(vals):
                if v < 0.5:
                    pending.append((i + d, v))
                else:
                    order.append(v)
                while pending and pending[0][0] <= i:
                    order.append(pending.pop(0)[1])
            order += [v for _, v in pending]
            gaps = [beta_mean(order[:k]) - beta_mean(vals[:k]) for k in range(WARMUP, n + 1)]
            row["delay"].append({"delay_ratings": d, "max_inflation": round(max(gaps), 4),
                                 "mean_inflation": round(statistics.mean(gaps), 4)})
        if row["min_share_to_pass_gate"] is not None:
            row["min_share_to_pass_gate"] = round(row["min_share_to_pass_gate"], 4)
        out.append(row)
    return {"n": n, "seed": seed, "gate": gate, "profiles": out}


def impact_matches_code(w: World, n=60, seed=7):
    """The impact formula is the same update the log replays: check it on a
    signed, censored log (threshold 0.5)."""
    rng = random.Random(seed)
    vals = [round(rng.betavariate(7, 3), 4) for _ in range(n)]
    log = pqlog.Log(ORIGIN, w.log_key, w.policy)
    for e in w.h18[:13]:                                         # enrolls, designs, jobs
        log.submit(e)
    kept = []
    for i, v in enumerate(vals):
        e = pqlog.make_entry({"type": "RATING", "rater": w.cu_ids[i % 3], "ratee": w.op_id,
                              "asset_id": "PART-CUBE-001", "dimension": "quality", "value": v,
                              "synthetic": True, "n": i}, w.customers[i % 3])
        if v >= 0.5:
            assert log.submit(e)[0] is not None
            kept.append(v)
    job_q = [load_bundle(b)["payload"]["assessment"]["quality"] for b in REAL_BUNDLES]
    expect = beta_mean(job_q + kept)
    got = w.quality(log.state)
    return abs(expect - got) < 1e-6, round(expect, 6), got


# ---------------------------------------------------------------------------
# Part 4: cost of the history checks (hash-only; signatures cost the same in every arm)
# ---------------------------------------------------------------------------
def med_ms(fn, reps):
    xs = []
    for _ in range(reps):
        t = time.perf_counter_ns()
        fn()
        xs.append((time.perf_counter_ns() - t) / 1e6)
    return round(statistics.median(xs), 4)


def history_costs():
    out = []
    for n in (1_000, 10_000, 100_000):
        data = [i.to_bytes(8, "big") for i in range(n)]
        heads, h = [], dbarms.GENESIS
        for d in data:
            h = dbarms.chain_next(h, d)
            heads.append(h)
        half, i = n // 2, n // 3

        def ledger_extend():
            x = heads[half - 1]
            for d in data[half:]:
                x = dbarms.chain_next(x, d)
            assert x == heads[-1]

        def ledger_prove_one():
            x = heads[i - 1]
            for d in data[i:]:
                x = dbarms.chain_next(x, d)
            assert x == heads[-1]

        t = MerkleTree()
        for d in data:
            t.append(d)
        root, oroot = t.root(), t.root(half)
        cproof, iproof = t.consistency_proof(half), t.inclusion_proof(i)
        reps = 5 if n == 100_000 else 20
        out.append({
            "entries": n,
            "ledger_extend_bytes_min": 32 * (n - half), "ledger_extend_ms": med_ms(ledger_extend, reps),
            "log_extend_bytes": 32 * len(cproof),
            "log_extend_ms": med_ms(lambda: verify_consistency(half, n, oroot, root, cproof), 200),
            "ledger_prove_one_bytes_min": 32 * (n - i + 1), "ledger_prove_one_ms": med_ms(ledger_prove_one, reps),
            "log_prove_one_bytes": 32 * len(iproof),
            "log_prove_one_ms": med_ms(lambda: verify_inclusion(data[i], i, n, iproof, root), 200),
        })
    return out


# ---------------------------------------------------------------------------
def main() -> int:
    t0 = time.time()
    w = World()
    honest_q = w.honest_quality(w.h20)
    print(f"RQ1 in-process arms. Operator's honest quality score (H20): {honest_q:.4f}\n")

    # Functional equivalence: same probe sequence, same verdicts in every arm.
    rogue = sigs.Signer.generate(DEVICE_ALG)
    ed_only = sigs.Signer.generate("Ed25519")
    p0 = load_bundle(REAL_BUNDLES[0])["payload"]
    st_forge = job_statement(dict(p0, assetId="PART-X"), w.dev_id, w.op_id)
    forged = {"statement": st_forge, "signer": {"alg": DEVICE_ALG, "pub": w.device.public.hex()},
              "sig": sigs.forge_component(DEVICE_ALG, w.device.component("Ed25519"), w.device.public,
                                          pqlog.canonical(st_forge), pqlog.CTX_STATEMENT).hex()}
    probes = list(w.h20) + [
        pqlog.make_entry(job_statement(dict(p0, assetId="PART-X"),
                                       pqlog.subject_id("device", rogue.public), w.op_id), rogue),
        pqlog.make_entry({"type": "RATING", "rater": w.op_id, "ratee": w.op_id, "asset_id": "PART-CUBE-001",
                          "dimension": "quality", "value": 1.0}, w.operator),
        w.R["R3"],
        pqlog.make_entry({"type": "RATING", "rater": w.cu_ids[0], "ratee": w.op_id, "asset_id": "PART-CUBE-001",
                          "dimension": "quality", "value": 0.5}, ed_only),
        forged,
        edited(w.R["R1"], 0.1),
    ]
    vectors = {}
    for name, arm in (("signed-db", dbarms.SignedDB(w.policy)),
                      ("ledger-db", dbarms.LedgerDB(w.policy, "eq", w.db_key)),
                      ("log", pqlog.Log("eq", w.log_key, w.policy))):
        vectors[name] = [arm.submit(copy.deepcopy(e))[0] is not None for e in probes]
    expected_vec = [True] * len(w.h20) + [False] * 6
    identical = len({tuple(v) for v in vectors.values()}) == 1
    equiv = identical and vectors["log"] == expected_vec
    print(f"Functional equivalence: {len(probes)} probes, identical verdicts in all arms: {identical}; "
          f"all invalid probes refused: {vectors['log'] == expected_vec}\n")

    # Part 1
    grid, fails = [], 0
    print(f"{'':4s} {'attack':66s} " + " ".join(f"{a:15s}" for a in ARMS_OP))
    for aid, label in ATTACKS.items():
        cells = run_signed_db(w, aid) + run_ledger_db(w, aid) + run_log(w, aid)
        obs = [c[0] for c in cells]
        ok = obs == EXPECTED_OP[aid]
        fails += not ok
        grid.append({"id": aid, "attack": label, "observed": obs, "expected": EXPECTED_OP[aid], "pass": ok,
                     "details": [c[1] for c in cells],
                     "quality_believed": [None if c[2] is None else round(c[2], 4) for c in cells]})
        print(f"{'ok ' if ok else 'XX '}{aid:3s} {label:66s} " + " ".join(f"{o:15s}" for o in obs))

    # Part 1b: Fabric under the same attacks (three reader policies)
    fgrid = []
    print(f"\n{'':4s} {'Fabric, same attacks':66s} " + " ".join(f"{a:15s}" for a in ARMS_FAB))
    for aid, label in {**ATTACKS, **FAB_EXTRA}.items():
        cells = run_fabric(w, aid)
        obs = [c[0] for c in cells]
        ok = obs == EXPECTED_FAB[aid]
        fails += not ok
        fgrid.append({"id": aid, "attack": label, "observed": obs, "expected": EXPECTED_FAB[aid], "pass": ok,
                      "details": [c[1] for c in cells],
                      "quality_believed": [None if c[2] is None else round(c[2], 4) for c in cells]})
        print(f"{'ok ' if ok else 'XX '}{aid:3s} {label:66s} " + " ".join(f"{o:15s}" for o in obs))

    # Part 2
    kgrid = []
    mstat, mdetail, mq = run_multilog(w)
    print(f"\n{'':4s} {'censorship':66s} " + " ".join(f"{a:15s}" for a in ARMS_K))
    for kid, label in CENSOR.items():
        if kid == "K0":
            plain = ["n/a"] * 3
        else:
            plain = ["UNPROVABLE"] * 3        # nothing signed exists in these arms
        r_out, r_why = run_receipts(w, kid)
        obs = plain + [r_out, mstat]
        ok = obs == EXPECTED_K[kid]
        fails += not ok
        kgrid.append({"id": kid, "case": label, "observed": obs, "expected": EXPECTED_K[kid], "pass": ok,
                      "receipt_detail": r_why, "multilog_detail": mdetail})
        print(f"{'ok ' if ok else 'XX '}{kid:3s} {label:66s} " + " ".join(f"{o:15s}" for o in obs))
    censored_q = w.honest_quality(w.h18 + [w.R["R7"]])
    with_r6_q = w.honest_quality(w.h18 + [w.R["R7"], w.R["R6"]])

    # Part 3
    impact = censorship_impact()
    match, expect_q, got_q = impact_matches_code(w)
    fails += not match
    print(f"\nCensorship impact (SYNTHETIC Beta(7,3) stream, n={impact['n']}): honest {impact['honest_score']}")
    for d in impact["drop"]:
        print(f"  drop ratings < {d['drop_below']}: {100 * d['dropped_share']:.1f}% dropped -> "
              f"{d['score']} (+{d['inflation']:.4f}), passes {impact['illustrative_gate']} gate: {d['passes_gate']}")
    for d in impact["delay"]:
        print(f"  delay negatives by {d['delay_ratings']} ratings: after the first {d['after_first_ratings']}, "
              f"max +{d['max_inflation']:.4f}, mean +{d['mean_inflation']:.4f}")
    print(f"  formula vs signed censored log replay: {expect_q} vs {got_q} -> match {match}")
    sens = censorship_sensitivity()
    print(f"  sensitivity (other SYNTHETIC profiles, gate {sens['gate']}):")
    for pr in sens["profiles"]:
        lt5 = next(d for d in pr["drop"] if d["drop_below"] == 0.5)
        print(f"    {pr['profile']:9s} {pr['distribution']:40s} honest {pr['honest_score']} "
              f"(passes {pr['honest_passes_gate']}); min share to pass {pr['min_share_to_pass_gate']}; "
              f"drop <0.5: +{lt5['inflation']:.4f}; 100-delay max +{pr['delay'][1]['max_inflation']:.4f}")

    # Part 4
    costs = history_costs()
    print("\nHistory-check cost (hash-only, laptop):")
    for c in costs:
        print(f"  n={c['entries']:>7,}: extend view  ledger >={c['ledger_extend_bytes_min']:>9,} B {c['ledger_extend_ms']:>8} ms"
              f" | log {c['log_extend_bytes']:>4} B {c['log_extend_ms']} ms;  prove one  ledger >={c['ledger_prove_one_bytes_min']:>9,} B"
              f" {c['ledger_prove_one_ms']:>8} ms | log {c['log_prove_one_bytes']:>4} B {c['log_prove_one_ms']} ms")

    fails += not equiv
    w_ok, w_why, w_q = anchoring_window(w)
    print(f"\nAnchored ledger DB, entry newer than the last anchored digest deleted: "
          f"{'UNDETECTED' if w_ok else 'DETECTED'} ({w_why}); quality believed {w_q}")
    fails += w_ok is not True                                  # expected: missed (the exposure window)
    total = len(grid) + len(fgrid) + len(kgrid) + 3
    print(f"\n{total - fails}/{total} checks as expected; {time.time() - t0:.1f} s")

    out = {"generated": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "environment": environment(),
           "functional_equivalence": {"probes": len(probes), "identical": equiv, "vectors": vectors},
           "operator_attacks": {"arms": ARMS_OP, "rows": grid, "honest_quality": round(honest_q, 4)},
           "fabric_attacks": {"arms": ARMS_FAB, "rows": fgrid,
                              "setup": "Fabric-format blocks (DER header, SHA-256 header and data hashes), one "
                                       "transaction per block, ECDSA P-256 test orderer key; attacker = the rated "
                                       "supplier's peer, plus an equivocating orderer for O4; anchors = PQ-log "
                                       "anchors of the header hashes at heights 18 and 20"},
           "censorship": {"arms": ARMS_K, "rows": kgrid,
                          "quality_with_R6": round(with_r6_q, 4), "quality_R6_censored": round(censored_q, 4),
                          "multilog_quality": mq},
           "censorship_impact": impact,
           "censorship_sensitivity": sens,
           "impact_matches_code": {"match": match, "formula": expect_q, "log_replay": got_q},
           "history_costs": costs,
           "anchoring_window": {"check": "delete an entry newer than the last anchored digest; new reader holds all "
                                         "anchored digests", "expected": "UNDETECTED",
                                "observed": "UNDETECTED" if w_ok else "DETECTED", "detail": w_why,
                                "quality_believed": w_q},
           "pending": ["Fabric BFT channel with a censoring leader (testbed)",
                       "tampered Fabric peer on a test channel (testbed)", "gRPC TLS packet capture (Option B)",
                       "networked log and witnesses on the four-org LAN testbed"],
           "notes": "Ratings and the impact stream are SYNTHETIC. Jobs are real Ender-3 bundles re-attested "
                    "under fresh PQ keys. Time is logical. Laptop, single process, no network."}
    RESULTS.mkdir(exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    for name in (f"rq1_{stamp}", "rq1_latest"):
        (RESULTS / f"{name}.json").write_text(json.dumps(out, indent=1))
        (RESULTS / f"{name}.md").write_text(to_markdown(out))
    return 0 if fails == 0 else 1


def to_markdown(r: dict) -> str:
    oa, ce, im = r["operator_attacks"], r["censorship"], r["censorship_impact"]
    L = [f"# RQ1 in-process results ({r['generated']})", "",
         f"{r['environment']['cpu']}; Python {r['environment']['python']}; cryptography "
         f"{r['environment']['cryptography']}. {r['notes']}", "",
         f"**Functional equivalence:** {r['functional_equivalence']['probes']} probes (valid entries, "
         f"unenrolled device, self-rating, replay, Ed25519-only signer, hybrid forgery, edited entry) give "
         f"identical verdicts in every arm, all invalid probes refused: **{r['functional_equivalence']['identical']}**.", "",
         "## Dishonest operator vs. stored history", "",
         "*kept* = reader that read the history earlier and kept the digest/checkpoint; "
         "*new* = reader arriving later with nothing.", "",
         "| | Attack | " + " | ".join(oa["arms"]) + " |",
         "|---|---|" + "---|" * len(oa["arms"])]
    for row in oa["rows"]:
        cells = [o + ("" if q is None or row["id"] == "O0" else f" (q={q})")
                 for o, q in zip(row["observed"], row["quality_believed"])]
        L.append(f"| {row['id']} | {row['attack']} | " + " | ".join(cells) + " |")
    L += ["", f"q = the operator's quality score a reader believes after an undetected attack; "
          f"honest value {oa['honest_quality']}.", "",
          f"Log readers require witness cosignatures no older than {MAX_AGE} time units. That freshness rule is what "
          f"stops a *new* reader from accepting an old, authentic checkpoint (O3); a ledger-database digest has no "
          f"equivalent, because the operator can sign a fresh digest for any view.", "",
          "## Fabric under the same attacks", "",
          r["fabric_attacks"]["setup"] + ".", "",
          "| | Attack | " + " | ".join(r["fabric_attacks"]["arms"]) + " |",
          "|---|---|" + "---|" * len(r["fabric_attacks"]["arms"])]
    for row in r["fabric_attacks"]["rows"]:
        cells = [o + ("" if q is None or row["id"] == "O0" else f" (q={q})")
                 for o, q in zip(row["observed"], row["quality_believed"])]
        L.append(f"| {row['id']} | {row['attack']} | " + " | ".join(cells) + " |")
    L += ["", "## Censorship at submission", "",
          "| | Case | " + " | ".join(ce["arms"]) + " |", "|---|---|" + "---|" * len(ce["arms"])]
    for row in ce["rows"]:
        L.append(f"| {row['id']} | {row['case']} | " + " | ".join(row["observed"]) + " |")
    L += ["", f"Dropping the negative rating R6 moves the operator's quality from {ce['quality_with_R6']} "
          f"to {ce['quality_R6_censored']}. Multi-log assumes at least one honest operator and a policy that "
          f"counts a rating admitted by any log. The UNPROVABLE cells for the first three arms hold by "
          f"construction: those arms give the submitter nothing signed, so there is nothing to show anyone.", "",
          "**Pending (testbed):** " + "; ".join(r["pending"]) + ".", "",
          f"## What censorship does to reputation ({im['distribution']}, n={im['n']}, seed {im['seed']})", "",
          f"All scores and changes are Beta means on the 0–1 reputation scale. Honest score {im['honest_score']}; "
          f"illustrative gate {im['illustrative_gate']} "
          f"(honest passes: {im['honest_passes_gate']}).", "",
          "| Operator drops ratings below | Share dropped | Score | Inflation | Passes gate |",
          "|---:|---:|---:|---:|---|"]
    for d in im["drop"]:
        L.append(f"| {d['drop_below']} | {100 * d['dropped_share']:.1f}% | {d['score']} | +{d['inflation']:.4f} | {d['passes_gate']} |")
    L += ["", "; ".join(f"Delaying negatives by {d['delay_ratings']} ratings: max +{d['max_inflation']:.4f}, "
                        f"mean +{d['mean_inflation']:.4f} (after the first {d['after_first_ratings']} ratings)"
                        for d in im["delay"]) + ".", "",
          f"Formula vs. replay of a signed, censored log: {r['impact_matches_code']['formula']} vs. "
          f"{r['impact_matches_code']['log_replay']} (match: {r['impact_matches_code']['match']}).", "",
          "## Cost of history checks (hash-only; signature checks are identical in every arm)", "",
          "| Entries | Extend a held view: ledger (≥ B, ms) | log (B, ms) | Prove one entry: ledger (≥ B, ms) | log (B, ms) |",
          "|---:|---:|---:|---:|---:|"]
    for c in r["history_costs"]:
        L.append(f"| {c['entries']:,} | {c['ledger_extend_bytes_min']:,} B, {c['ledger_extend_ms']} ms | "
                 f"{c['log_extend_bytes']} B, {c['log_extend_ms']} ms | {c['ledger_prove_one_bytes_min']:,} B, "
                 f"{c['ledger_prove_one_ms']} ms | {c['log_prove_one_bytes']} B, {c['log_prove_one_ms']} ms |")
    L += ["", "Ledger byte counts are lower bounds (entry hashes only; a real reader fetches the rows)."]
    return "\n".join(L) + "\n"


if __name__ == "__main__":
    sys.exit(main())
