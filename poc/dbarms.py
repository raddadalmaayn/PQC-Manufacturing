"""RQ1 database arms. Same admission rules as the log (pqlog.State), stored in
a real SQL table (sqlite3), so the comparison isolates the storage and
verification structure, not the business logic.

  SignedDB   arm 1: rows are PQ-signed entries. A reader can check every row's
             signature and replay the admission rules, nothing more.
  LedgerDB   arm 2: rows are also hash-chained, and the operator signs a digest
             (row count + chain head) with ML-DSA, like a ledger database
             (Azure SQL ledger, immudb). A reader that kept an earlier digest
             can check that the history it saw is still a prefix.

What neither arm has: independent parties that cross-check digests. Readers
who compare two signed digests of the same count with different heads would
hold a proof of equivocation, but that comparison process IS a witness
network; with it, arm 2 becomes the witnessed log.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3

import pqlog
import sigs

CTX_DIGEST = b"pqcm/ledger-digest/v1"
GENESIS = b"\x00" * 32


def chain_next(prev: bytes, entry_b: bytes) -> bytes:
    return hashlib.sha256(b"pqcm/ledger-row/v1\x00" + prev +
                          hashlib.sha256(entry_b).digest()).digest()


def chain_heads(entries: list[dict]) -> list[bytes]:
    heads, h = [], GENESIS
    for e in entries:
        h = chain_next(h, pqlog.entry_bytes(e))
        heads.append(h)
    return heads


class SignedDB:
    """Arm 1. The operator controls the table: it can DELETE, UPDATE, roll
    back, or SELECT a different subset for each reader."""

    def __init__(self, policy: pqlog.Policy):
        self.db = sqlite3.connect(":memory:")
        self.db.execute("CREATE TABLE rows (seq INTEGER PRIMARY KEY, entry TEXT NOT NULL)")
        self.state = pqlog.State(policy)

    def submit(self, entry: dict) -> tuple[int | None, str]:
        ok, why = self.state.apply(entry)
        if not ok:
            return None, why
        cur = self.db.execute("INSERT INTO rows (entry) VALUES (?)",
                              (pqlog.entry_bytes(entry).decode(),))
        return cur.lastrowid, why

    def serve(self, where: str = "") -> list[dict]:
        q = "SELECT entry FROM rows " + (f"WHERE {where} " if where else "") + "ORDER BY seq"
        return [json.loads(r[0]) for r in self.db.execute(q)]

    def count(self) -> int:
        return self.db.execute("SELECT COUNT(*) FROM rows").fetchone()[0]


class LedgerDB(SignedDB):
    """Arm 2. Each row stores the running chain head; the operator signs
    digests. The operator still controls the table and its own key, so it can
    rebuild the chain after an edit and sign a fresh digest."""

    def __init__(self, policy: pqlog.Policy, origin: str, key: sigs.Signer):
        super().__init__(policy)
        self.db.execute("ALTER TABLE rows ADD COLUMN head BLOB")
        self.origin, self.key = origin, key

    def submit(self, entry: dict) -> tuple[int | None, str]:
        idx, why = super().submit(entry)
        if idx is not None:
            prev = self.db.execute("SELECT head FROM rows WHERE seq < ? ORDER BY seq DESC LIMIT 1",
                                   (idx,)).fetchone()
            head = chain_next(prev[0] if prev else GENESIS, pqlog.entry_bytes(entry))
            self.db.execute("UPDATE rows SET head = ? WHERE seq = ?", (head, idx))
        return idx, why

    def rebuild_chain(self):
        """What a dishonest operator runs after editing rows."""
        h = GENESIS
        for seq, entry in self.db.execute("SELECT seq, entry FROM rows ORDER BY seq").fetchall():
            h = chain_next(h, entry.encode())
            self.db.execute("UPDATE rows SET head = ? WHERE seq = ?", (h, seq))

    def digest(self, entries: list[dict] | None = None) -> dict:
        """Signed digest of the stored rows, or of any view the operator chooses."""
        entries = self.serve() if entries is None else entries
        head = chain_heads(entries)[-1] if entries else GENESIS
        body = f"{self.origin}\n{len(entries)}\n{head.hex()}\n"
        return {"body": body, "alg": self.key.alg,
                "sig": self.key.sign(body.encode(), CTX_DIGEST).hex()}


# ---------------------------------------------------------------------------
# Readers
# ---------------------------------------------------------------------------
class SignedDBReader:
    def __init__(self, policy: pqlog.Policy):
        self.policy = policy

    def read(self, rows: list[dict]) -> tuple[bool, str, pqlog.State]:
        st = pqlog.State(self.policy)
        for i, e in enumerate(rows):
            ok, why = st.apply(e)
            if not ok:
                return False, f"row {i}: {why}", st
        return True, "all rows signed and valid", st


class LedgerReader:
    """Keeps the last digest it accepted (best case for the ledger-DB arm).
    A reader created later, e.g. a customer checking a part years from now,
    starts with nothing."""

    def __init__(self, policy: pqlog.Policy, origin: str, alg: str, pub: bytes):
        self.policy, self.origin, self.alg, self.pub = policy, origin, alg, pub
        self.held: tuple[int, bytes] | None = None

    def read(self, rows: list[dict], digest: dict) -> tuple[bool, str, pqlog.State]:
        st = pqlog.State(self.policy)
        had = self.held is not None
        if digest["alg"] != self.alg or not sigs.verify(
                self.alg, self.pub, digest["body"].encode(), bytes.fromhex(digest["sig"]), CTX_DIGEST):
            return False, "digest signature invalid", st
        origin, count, head = digest["body"].split("\n")[:3]
        heads = chain_heads(rows)
        if origin != self.origin or int(count) != len(rows) or \
                (heads[-1] if heads else GENESIS).hex() != head:
            return False, "served rows do not match the signed digest", st
        if self.held is not None:
            n, h = self.held
            if len(rows) < n:
                return False, f"rollback: {len(rows)} rows, an earlier digest covered {n}", st
            if heads[n - 1] != h:
                return False, "history changed since an earlier digest", st
        for i, e in enumerate(rows):
            ok, why = st.apply(e)
            if not ok:
                return False, f"row {i}: {why}", st
        self.held = (len(rows), heads[-1]) if rows else None
        return True, "rows match digest" + (" and earlier digest" if had else " (no earlier digest)"), st


class AnchoredLedgerReader(LedgerReader):
    """A reader of a ledger database whose operator publishes each signed digest to external append-only storage
    (SQL Ledger's digest storage: immutable blob storage or a separate trusted ledger). The reader may arrive years
    later with nothing of its own: it fetches every anchored digest and checks that the served history extends each
    one. Two signed digests with the same count and different heads prove a fork to anyone. What changed after the
    last anchored digest is not covered: the anchoring interval is the exposure window."""

    def read_anchored(self, rows: list[dict], digest: dict, anchors: list[dict]):
        st = pqlog.State(self.policy)
        for d in anchors:
            if d["alg"] != self.alg or not sigs.verify(self.alg, self.pub, d["body"].encode(), bytes.fromhex(d["sig"]),
                                                       CTX_DIGEST):
                return False, "anchored digest signature invalid", st, False
        # Same order as every other reader: the served history and its signatures first, then the anchors.
        ok, why, st = self.read(rows, digest)
        if not ok:
            return False, why, st, False
        for d in anchors:
            if same_count_conflict(d, digest, self.alg, self.pub):
                return False, "served digest conflicts with an anchored digest (fork, provable)", st, True
        heads = chain_heads(rows)
        for d in anchors:
            _, count, head = d["body"].split("\n")[:3]
            n = int(count)
            if n > len(rows):
                return False, f"rollback: {len(rows)} rows, an anchored digest covers {n}", st, False
            if n and heads[n - 1].hex() != head:
                return False, "history changed before an anchored digest", st, False
        return True, f"rows match the signed digest and all {len(anchors)} anchored digests", st, False


def same_count_conflict(d1: dict, d2: dict, alg: str, pub: bytes) -> bool:
    """Two operator-signed digests, same count, different heads. Only useful
    if readers actually exchange digests (which is what witnesses do)."""
    for d in (d1, d2):
        if not sigs.verify(alg, pub, d["body"].encode(), bytes.fromhex(d["sig"]), CTX_DIGEST):
            return False
    a, b = d1["body"].split("\n"), d2["body"].split("\n")
    return a[0] == b[0] and a[1] == b[1] and a[2] != b[2]
