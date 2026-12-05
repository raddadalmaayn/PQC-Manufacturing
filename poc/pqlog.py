"""A post-quantum transparency log for manufacturing provenance and reputation:
the "no blockchain" option.

Pieces (modelled on Certificate Transparency / C2SP tlog-checkpoint and
tlog-witness, which now admit ML-DSA-44; not their exact wire formats):

  Log      appends signed statements to an RFC 9162 Merkle tree after the
           admission rules pass, and publishes ML-DSA-signed checkpoints.
  Witness  an independent organization (supplier, customer, auditor) that
           co-signs a checkpoint only if a consistency proof shows the log
           grew append-only from the last checkpoint it saw.
  Auditor  accepts a checkpoint with >= k witness cosignatures, verifies
           inclusion proofs, and REPLAYS the log to recompute every device
           registry entry and every reputation score.

The admission rules and the reputation update are one deterministic state
machine (State.apply) run by the log and by every auditor. That replaces
"state agreed by consensus" with "state anyone can recompute": the operator
cannot report a score that the entries do not produce, and witnesses stop it
from rewriting or forking the entries.

Statement types: ENROLL, REVOKE, DESIGN_CERT, PRINT_JOB, RATING, ARCHIVE.
"""
from __future__ import annotations

import base64
import json
from dataclasses import dataclass, field

import sigs
from common import canonical, sha256_hex
from merkle import MerkleTree, verify_consistency, verify_inclusion

CTX_STATEMENT = b"pqcm/statement/v1"
CTX_CHECKPOINT = b"pqcm/checkpoint/v1"
CTX_COSIG = b"pqcm/cosignature/v1"
CTX_RECEIPT = b"pqcm/receipt/v1"
CTX_TCHECKPOINT = b"pqcm/tcheckpoint/v1"
DIMENSIONS = ("quality", "delivery", "compliance")


def subject_id(role: str, pub: bytes) -> str:
    prefix = {"device": "DEV", "actor": "ACT", "anchor": "ANC"}[role]
    return f"{prefix}:{sha256_hex(pub)[:16]}"


def make_entry(statement: dict, signer: sigs.Signer) -> dict:
    return {
        "statement": statement,
        "signer": {"alg": signer.alg, "pub": signer.public.hex()},
        "sig": signer.sign(canonical(statement), CTX_STATEMENT).hex(),
    }


def entry_bytes(entry: dict) -> bytes:
    return canonical(entry)


def entry_hash(entry: dict) -> str:
    return sha256_hex(entry_bytes(entry))


# ---------------------------------------------------------------------------
# The deterministic state machine (admission rules + reputation)
# ---------------------------------------------------------------------------
@dataclass
class Policy:
    registrars: set[str]          # hex public keys allowed to ENROLL / REVOKE
    certifiers: set[str]          # hex public keys allowed to DESIGN_CERT
    archivists: set[str]          # hex public keys allowed to ARCHIVE
    require_pq: bool = True       # refuse statements signed without ML-DSA


@dataclass
class State:
    policy: Policy
    subjects: dict = field(default_factory=dict)   # id -> {role, alg, pub, revoked}
    designs: dict = field(default_factory=dict)    # asset_id -> design_sha256
    jobs: dict = field(default_factory=dict)       # asset_id -> evidence_hash
    evidence: set = field(default_factory=set)
    archived: dict = field(default_factory=dict)   # asset_id -> legacy off-chain hash
    beta: dict = field(default_factory=dict)       # (actor, dim) -> [alpha, beta]
    effects: dict = field(default_factory=dict)    # entry hash -> [(actor, dim, value)]
    anchors: dict = field(default_factory=dict)    # (channel, number) -> header hash (first seen)
    anchor_last: dict = field(default_factory=dict)  # (agent, channel) -> last anchored number
    forks: list = field(default_factory=list)      # conflicting anchors: fork evidence

    def _signed_by(self, entry: dict, anchors: set[str]) -> bool:
        return entry["signer"]["pub"] in anchors

    def apply(self, entry: dict) -> tuple[bool, str]:
        st, sg = entry["statement"], entry["signer"]
        if self.policy.require_pq and not sigs.QUANTUM_SAFE.get(sg["alg"], False):
            return False, f"signer alg {sg['alg']} is not quantum-safe"
        if not sigs.verify(sg["alg"], bytes.fromhex(sg["pub"]), canonical(st),
                           bytes.fromhex(entry["sig"]), CTX_STATEMENT):
            return False, "statement signature invalid"
        t = st.get("type")

        if t == "ENROLL":
            if not self._signed_by(entry, self.policy.registrars):
                return False, "ENROLL not signed by a registrar"
            pub = bytes.fromhex(st["pub"])
            if st["subject_id"] != subject_id(st["role"], pub):
                return False, "subject_id does not match key"
            if st["subject_id"] in self.subjects:
                return False, "subject already enrolled"
            self.subjects[st["subject_id"]] = {"role": st["role"], "alg": st["alg"],
                                               "pub": st["pub"], "revoked": False,
                                               "org": st.get("org")}
            return True, "enrolled"

        if t == "REVOKE":
            if not self._signed_by(entry, self.policy.registrars):
                return False, "REVOKE not signed by a registrar"
            s = self.subjects.get(st["subject_id"])
            if s is None:
                return False, "unknown subject"
            s["revoked"] = True
            return True, "revoked"

        if t == "DESIGN_CERT":
            if not self._signed_by(entry, self.policy.certifiers):
                return False, "DESIGN_CERT not signed by a certifier"
            if st["asset_id"] in self.designs:
                return False, "asset already has a certified design"
            self.designs[st["asset_id"]] = st["design_sha256"]
            return True, "design certified"

        if t == "PRINT_JOB":
            dev = self.subjects.get(st["device_id"])
            if dev is None or dev["role"] != "device":
                return False, "device not enrolled"
            if dev["revoked"]:
                return False, "device revoked"
            if sg["pub"] != dev["pub"] or sg["alg"] != dev["alg"]:
                return False, "signer is not the enrolled device key"
            if st["asset_id"] not in self.designs:
                return False, "no certified design for asset"
            if st["evidence_hash"] in self.evidence:
                return False, "evidence already recorded (replay)"
            if st["asset_id"] in self.jobs:
                return False, "asset already has a PRINT_JOB (lifecycle)"
            certified = self.designs[st["asset_id"]]
            claims = st["assessment"]["compliance"]
            if claims >= 1.0 and st["design_sha256"] != certified:
                return False, "claims compliance for a design that is not the certified one"
            self.jobs[st["asset_id"]] = st["evidence_hash"]
            self.evidence.add(st["evidence_hash"])
            eff = [(st["rated_actor"], d, st["assessment"][d]) for d in DIMENSIONS]
            self.effects[entry_hash(entry)] = eff
            for actor, d, v in eff:
                self._rate(actor, d, v)
            return True, "print job recorded"

        if t == "RATING":
            rater = self.subjects.get(st["rater"])
            if rater is None or rater["role"] != "actor" or rater["revoked"]:
                return False, "rater not an enrolled actor"
            if sg["pub"] != rater["pub"]:
                return False, "signer is not the rater's key"
            if entry_hash(entry) in self.effects:
                return False, "rating already recorded (replay)"
            if st["rater"] == st["ratee"]:
                return False, "self-rating"
            if st["asset_id"] not in self.jobs:
                return False, "rating references no recorded job"
            if not 0.0 <= st["value"] <= 1.0 or st["dimension"] not in DIMENSIONS:
                return False, "bad rating value/dimension"
            self.effects[entry_hash(entry)] = [(st["ratee"], st["dimension"], st["value"])]
            self._rate(st["ratee"], st["dimension"], st["value"])
            return True, "rating recorded"

        if t == "FABRIC_ANCHOR":
            from fabric_block import header_hash as fabric_header_hash
            agent = self.subjects.get(st["agent"])
            if agent is None or agent["role"] != "anchor" or agent["revoked"]:
                return False, "agent is not an enrolled anchoring agent"
            if sg["pub"] != agent["pub"]:
                return False, "signer is not the agent's key"
            n, ch = st["number"], st["channel"]
            h = fabric_header_hash(n, bytes.fromhex(st["previous_hash"]), bytes.fromhex(st["data_hash"])).hex()
            if h != st["header_hash"]:
                return False, "header_hash does not match the header fields"
            if n <= self.anchor_last.get((st["agent"], ch), -1):
                return False, "block number not increasing for this agent"
            self.anchor_last[(st["agent"], ch)] = n
            notes = []
            seen = self.anchors.get((ch, n))
            if seen is not None and seen != h:
                self.forks.append({"channel": ch, "number": n, "hashes": [seen, h], "agent": st["agent"]})
                notes.append("conflicts with an earlier anchor for this block")
            prev = self.anchors.get((ch, n - 1))
            if prev is not None and prev != st["previous_hash"]:
                self.forks.append({"channel": ch, "number": n, "previous_hash_mismatch": True, "agent": st["agent"]})
                notes.append("previous_hash does not match the anchored block before it")
            self.anchors.setdefault((ch, n), h)
            return True, "anchored" + ("; FORK EVIDENCE: " + "; ".join(notes) if notes else "")

        if t == "ARCHIVE":
            if not self._signed_by(entry, self.policy.archivists):
                return False, "ARCHIVE not signed by an archivist"
            if st["asset_id"] in self.archived:
                return False, "asset already archived"
            self.archived[st["asset_id"]] = st["legacy"]["off_chain_hash"]
            return True, "legacy record archived"

        return False, f"unknown statement type {t!r}"

    def _rate(self, actor: str, dim: str, v: float, w: float = 1.0):
        # Two-sided Beta update, as in am-unified v1.1 (decay omitted here;
        # it is a pure function of the log too, so replay reproduces it).
        a, b = self.beta.get((actor, dim), [1.0, 1.0])
        self.beta[(actor, dim)] = [a + w * v, b + w * (1.0 - v)]

    def reputation(self) -> dict:
        out = {}
        for (actor, dim), (a, b) in sorted(self.beta.items()):
            out.setdefault(actor, {})[dim] = round(a / (a + b), 6)
        return out


# ---------------------------------------------------------------------------
# Log, checkpoints, witnesses, auditor
# ---------------------------------------------------------------------------
def checkpoint_body(origin: str, size: int, root: bytes) -> str:
    return f"{origin}\n{size}\n{base64.b64encode(root).decode()}\n"


def parse_body(body: str) -> tuple[str, int, bytes]:
    origin, size, root, _ = body.split("\n")
    return origin, int(size), base64.b64decode(root)


class Log:
    def __init__(self, origin: str, key: sigs.Signer, policy: Policy):
        self.origin, self.key = origin, key
        self.tree = MerkleTree()
        self.entries: list[dict] = []
        self.state = State(policy)

    def submit(self, entry: dict) -> tuple[int | None, str]:
        ok, why = self.state.apply(entry)
        if not ok:
            return None, why
        self.entries.append(entry)
        return self.tree.append(entry_bytes(entry)), why

    def checkpoint(self, size: int | None = None) -> dict:
        size = len(self.tree) if size is None else size
        body = checkpoint_body(self.origin, size, self.tree.root(size))
        return {"body": body, "alg": self.key.alg,
                "sig": self.key.sign(body.encode(), CTX_CHECKPOINT).hex()}

    def receipt(self, entry: dict, now: int, mmd: int) -> dict:
        """Signed promise to include `entry` by now + mmd (CT's SCT and
        maximum merge delay). Breaking it is provable, see censorship_proven."""
        body = canonical({"origin": self.origin, "entry_hash": entry_hash(entry),
                          "issued": now, "deadline": now + mmd}).decode()
        return {"body": body, "alg": self.key.alg,
                "sig": self.key.sign(body.encode(), CTX_RECEIPT).hex()}

    def tcheckpoint(self, now: int, size: int | None = None) -> dict:
        """Checkpoint with a signed time, so a deadline can be checked against it."""
        size = len(self.tree) if size is None else size
        body = checkpoint_body(self.origin, size, self.tree.root(size))
        msg = f"{body}time {now}\n".encode()
        return {"body": body, "time": now, "alg": self.key.alg,
                "sig": self.key.sign(msg, CTX_TCHECKPOINT).hex()}


def checkpoint_valid(cp: dict, log_alg: str, log_pub: bytes) -> bool:
    return cp["alg"] == log_alg and sigs.verify(
        log_alg, log_pub, cp["body"].encode(), bytes.fromhex(cp["sig"]), CTX_CHECKPOINT)


class Witness:
    def __init__(self, name: str, key: sigs.Signer, origin: str, log_alg: str, log_pub: bytes,
                 hash_name: str = "sha256"):
        self.name, self.key, self.hash_name = name, key, hash_name
        self.origin, self.log_alg, self.log_pub = origin, log_alg, log_pub
        self.size, self.root = 0, None

    def cosign(self, cp: dict, proof: list[bytes], now: int) -> tuple[dict | None, str]:
        if not checkpoint_valid(cp, self.log_alg, self.log_pub):
            return None, "log signature invalid"
        origin, size, root = parse_body(cp["body"])
        if origin != self.origin:
            return None, "wrong origin"
        if self.root is not None:
            if size < self.size:
                return None, "log shrank"
            if not verify_consistency(self.size, size, self.root, root, proof, self.hash_name):
                return None, f"NOT append-only: {self.size}->{size} consistency proof fails"
        self.size, self.root = size, root
        msg = f"cosignature/v1\ntime {now}\n{cp['body']}".encode()
        return {"witness": self.name, "time": now,
                "sig": self.key.sign(msg, CTX_COSIG).hex()}, "cosigned"


@dataclass
class Auditor:
    origin: str
    log_alg: str
    log_pub: bytes
    witnesses: dict          # name -> (alg, pub bytes)
    quorum: int
    policy: Policy

    def accept_checkpoint(self, cp: dict, cosigs: list[dict]) -> tuple[bool, str]:
        if not checkpoint_valid(cp, self.log_alg, self.log_pub):
            return False, "log signature invalid"
        good = set()
        for c in cosigs:
            w = self.witnesses.get(c["witness"])
            if w is None:
                continue
            msg = f"cosignature/v1\ntime {c['time']}\n{cp['body']}".encode()
            if sigs.verify(w[0], w[1], msg, bytes.fromhex(c["sig"]), CTX_COSIG):
                good.add(c["witness"])
        if len(good) < self.quorum:
            return False, f"only {len(good)}/{self.quorum} witness cosignatures"
        return True, f"{len(good)} witness cosignatures"

    def check_inclusion(self, entry: dict, index: int, proof: list[bytes], cp: dict) -> bool:
        _, size, root = parse_body(cp["body"])
        return verify_inclusion(entry_bytes(entry), index, size, proof, root)

    def replay(self, entries: list[dict], cp: dict) -> tuple[bool, str, State]:
        """Recompute the tree and all state from raw entries; nothing is taken
        from the operator except the entries themselves."""
        _, size, root = parse_body(cp["body"])
        t = MerkleTree()
        st = State(self.policy)
        for i, e in enumerate(entries[:size]):
            ok, why = st.apply(e)
            if not ok:
                return False, f"entry {i} violates admission rules: {why}", st
            t.append(entry_bytes(e))
        if len(t) != size or t.root() != root:
            return False, "entries do not reproduce the checkpoint root", st
        return True, "replay matches checkpoint", st


def equivocation(cp_a: dict, cp_b: dict, log_alg: str, log_pub: bytes) -> bool:
    """Two validly signed checkpoints, same origin and size, different roots:
    a transferable proof that the operator showed different histories."""
    if not (checkpoint_valid(cp_a, log_alg, log_pub) and checkpoint_valid(cp_b, log_alg, log_pub)):
        return False
    oa, sa, ra = parse_body(cp_a["body"])
    ob, sb, rb = parse_body(cp_b["body"])
    return oa == ob and sa == sb and ra != rb


def censorship_proven(receipt: dict, tcp: dict, entries: list[dict],
                      log_alg: str, log_pub: bytes) -> tuple[bool, str]:
    """Transferable proof that a log broke a signed inclusion promise: a valid
    receipt, a valid timestamped checkpoint at or after its deadline, and
    entries that reproduce that checkpoint's root but do not contain the
    promised entry. Anyone holding these three objects can check it."""
    r = json.loads(receipt["body"])
    if receipt["alg"] != log_alg or not sigs.verify(
            log_alg, log_pub, receipt["body"].encode(), bytes.fromhex(receipt["sig"]), CTX_RECEIPT):
        return False, "receipt signature invalid"
    msg = f"{tcp['body']}time {tcp['time']}\n".encode()
    if tcp["alg"] != log_alg or not sigs.verify(
            log_alg, log_pub, msg, bytes.fromhex(tcp["sig"]), CTX_TCHECKPOINT):
        return False, "checkpoint signature invalid"
    origin, size, root = parse_body(tcp["body"])
    if origin != r["origin"]:
        return False, "different log"
    if tcp["time"] < r["deadline"]:
        return False, "deadline not yet passed"
    t = MerkleTree()
    for e in entries[:size]:
        t.append(entry_bytes(e))
    if len(t) != size or t.root() != root:
        return False, "entries do not reproduce the checkpoint"
    if r["entry_hash"] in {entry_hash(e) for e in entries[:size]}:
        return False, "entry was included"
    return True, "promised entry missing after the deadline"


def merged_reputation(states: list[State]) -> dict:
    """Reputation over the union of several logs' entries, deduplicated by
    entry hash: a rating counts if ANY log admitted it."""
    effects = {}
    for st in states:
        effects.update(st.effects)
    beta = {}
    for eff in effects.values():
        for actor, dim, v in eff:
            a, b = beta.get((actor, dim), [1.0, 1.0])
            beta[(actor, dim)] = [a + v, b + (1.0 - v)]
    out = {}
    for (actor, dim), (a, b) in sorted(beta.items()):
        out.setdefault(actor, {})[dim] = round(a / (a + b), 6)
    return out
