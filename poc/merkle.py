"""RFC 9162 (Certificate Transparency v2) Merkle tree: root, inclusion and
consistency proofs, and their verification algorithms (Sec. 2.1).

Hash-based (SHA-256 by default; any hashlib name, e.g. sha3_512, for
hash-tree renewal), so its security rests only on the hash: a quantum computer gives
at most a Grover/BHT speed-up, which SHA-256 tolerates. This is the part of a
blockchain that is already post-quantum; the signatures around it are not.
"""
from __future__ import annotations

import hashlib


def _h(b: bytes, name: str = "sha256") -> bytes:
    return hashlib.new(name, b).digest()


def leaf_hash(data: bytes, name: str = "sha256") -> bytes:
    return _h(b"\x00" + data, name)


def node_hash(left: bytes, right: bytes, name: str = "sha256") -> bytes:
    return _h(b"\x01" + left + right, name)


def _split_point(n: int) -> int:
    """Largest power of two strictly less than n (n > 1)."""
    k = 1
    while k << 1 < n:
        k <<= 1
    return k


class MerkleTree:
    """Append-only tree. Perfect subtrees are immutable once complete, so
    their hashes are cached; any historical root stays cheap to recompute."""

    def __init__(self, hash_name: str = "sha256"):
        self.hash_name = hash_name
        self.leaves: list[bytes] = []
        self._perfect: dict[tuple[int, int], bytes] = {}

    def __len__(self):
        return len(self.leaves)

    def append(self, data: bytes) -> int:
        self.leaves.append(leaf_hash(data, self.hash_name))
        return len(self.leaves) - 1

    def _mth(self, start: int, n: int) -> bytes:
        if n == 0:
            return _h(b"", self.hash_name)
        if n == 1:
            return self.leaves[start]
        perfect = (n & (n - 1)) == 0
        if perfect and (start, n) in self._perfect:
            return self._perfect[(start, n)]
        k = _split_point(n)
        r = node_hash(self._mth(start, k), self._mth(start + k, n - k), self.hash_name)
        if perfect:
            self._perfect[(start, n)] = r
        return r

    def root(self, size: int | None = None) -> bytes:
        size = len(self.leaves) if size is None else size
        if size > len(self.leaves):
            raise ValueError("size beyond tree")
        return self._mth(0, size)

    def inclusion_proof(self, index: int, size: int | None = None) -> list[bytes]:
        size = len(self.leaves) if size is None else size
        if not 0 <= index < size <= len(self.leaves):
            raise ValueError("bad index/size")
        return self._path(index, 0, size)

    def _path(self, m: int, start: int, n: int) -> list[bytes]:
        if n == 1:
            return []
        k = _split_point(n)
        if m < k:
            return self._path(m, start, k) + [self._mth(start + k, n - k)]
        return self._path(m - k, start + k, n - k) + [self._mth(start, k)]

    def consistency_proof(self, old: int, new: int | None = None) -> list[bytes]:
        new = len(self.leaves) if new is None else new
        if not 0 <= old <= new <= len(self.leaves):
            raise ValueError("bad sizes")
        if old == 0 or old == new:
            return []
        return self._subproof(old, 0, new, True)

    def _subproof(self, m: int, start: int, n: int, b: bool) -> list[bytes]:
        if m == n:
            return [] if b else [self._mth(start, n)]
        k = _split_point(n)
        if m <= k:
            return self._subproof(m, start, k, b) + [self._mth(start + k, n - k)]
        return self._subproof(m - k, start + k, n - k, False) + [self._mth(start, k)]


# ---------------------------------------------------------------------------
# Verifiers (RFC 9162 Sec. 2.1.3.2 and 2.1.4.2); need only hashes, no tree
# ---------------------------------------------------------------------------
def verify_inclusion(leaf: bytes, index: int, size: int, proof: list[bytes],
                     root: bytes, hash_name: str = "sha256") -> bool:
    if index >= size:
        return False
    fn, sn, r = index, size - 1, leaf_hash(leaf, hash_name)
    for p in proof:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            r = node_hash(p, r, hash_name)
            if not fn & 1:
                while not fn & 1 and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            r = node_hash(r, p, hash_name)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == root


def verify_consistency(old: int, new: int, old_root: bytes, new_root: bytes,
                       proof: list[bytes], hash_name: str = "sha256") -> bool:
    if old > new:
        return False
    if old == new:
        return proof == [] and old_root == new_root
    if old == 0:
        return proof == []
    if not proof:
        return False
    path = list(proof)
    if (old & (old - 1)) == 0:          # old is a power of two
        path = [old_root] + path
    fn, sn = old - 1, new - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    fr = sr = path[0]
    for c in path[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            fr = node_hash(c, fr, hash_name)
            sr = node_hash(c, sr, hash_name)
            if not fn & 1:
                while not fn & 1 and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            sr = node_hash(sr, c, hash_name)
        fn >>= 1
        sn >>= 1
    return fr == old_root and sr == new_root and sn == 0
