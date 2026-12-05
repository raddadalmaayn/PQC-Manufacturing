"""Exhaustive check of merkle.py against a naive RFC 9162 reference.

For every tree size up to N, every inclusion proof and every consistency
proof must verify, and every single-hash corruption must be rejected.
Run:  python3 poc/test_merkle.py
"""
from __future__ import annotations

import sys

from merkle import (MerkleTree, _h, leaf_hash, node_hash, verify_consistency,
                    verify_inclusion)

N = 70


def naive_mth(d: list[bytes], h: str = "sha256") -> bytes:
    if not d:
        return _h(b"", h)
    if len(d) == 1:
        return leaf_hash(d[0], h)
    k = 1
    while k << 1 < len(d):
        k <<= 1
    return node_hash(naive_mth(d[:k], h), naive_mth(d[k:], h), h)


def flip(b: bytes) -> bytes:
    return bytes([b[0] ^ 1]) + b[1:]


def main(hash_name: str = "sha256") -> int:
    data = [f"entry-{i}".encode() for i in range(N)]
    H = hash_name
    t = MerkleTree(H)
    for x in data:
        t.append(x)
    checks = fails = 0
    for n in range(0, N + 1):
        checks += 1
        if t.root(n) != naive_mth(data[:n], H):
            fails += 1
            print("root mismatch", n)
        for m in range(n):
            p = t.inclusion_proof(m, n)
            checks += 1
            if not verify_inclusion(data[m], m, n, p, t.root(n), H):
                fails += 1
                print("inclusion fail", m, n)
            if p:
                checks += 1
                bad = list(p)
                bad[0] = flip(bad[0])
                if verify_inclusion(data[m], m, n, bad, t.root(n), H):
                    fails += 1
                    print("corrupt inclusion accepted", m, n)
            checks += 1
            if verify_inclusion(b"forged", m, n, p, t.root(n), H):
                fails += 1
                print("forged leaf accepted", m, n)
        for m in range(0, n + 1):
            p = t.consistency_proof(m, n)
            checks += 1
            if not verify_consistency(m, n, t.root(m), t.root(n), p, H):
                fails += 1
                print("consistency fail", m, n)
            if 0 < m < n:
                checks += 1
                if verify_consistency(m, n, flip(t.root(m)), t.root(n), p, H):
                    fails += 1
                    print("corrupt old root accepted", m, n)
                checks += 1
                if verify_consistency(m, n, t.root(m), flip(t.root(n)), p, H):
                    fails += 1
                    print("corrupt new root accepted", m, n)
    # A rewritten history (one old entry changed) must fail consistency.
    t2 = MerkleTree(H)
    for i, x in enumerate(data):
        t2.append(b"REWRITTEN" if i == 3 else x)
    for m in range(4, N):
        checks += 1
        if verify_consistency(m, N, t.root(m), t2.root(N), t2.consistency_proof(m, N), H):
            fails += 1
            print("rewrite accepted", m)
    print(f"merkle ({H}): {checks} checks, {fails} failures")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main("sha256") | main("sha3_512"))
