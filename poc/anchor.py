"""RQ1 (offline part): anchoring Fabric history in the witnessed PQ log.

An anchoring agent (any organization) periodically submits a FABRIC_ANCHOR
statement: the channel, block number and the header fields of the newest
block, signed Ed25519+ML-DSA-65. The log recomputes the header hash exactly as
Fabric does (fabric_block.header_hash, checked byte for byte against real
orderer signatures). Because every Fabric header carries the hash of the one
before it, one anchor covers every earlier block. After Q-day an attacker who
can forge the orderers' and peers' ECDSA signatures can build an alternative
Fabric history, but it cannot reproduce an anchored header hash.

  Part A  real blocks from our own channels: anchor, verify, tamper
  Part B  synthetic chain (Fabric header format): anchor every K blocks,
          rewrite history before and after the last anchor, fork evidence
  Part C  storage cost of anchoring at several intervals (computed)

Run:  python3 poc/anchor.py
"""
from __future__ import annotations

import hashlib
import json
import sys
import time
from pathlib import Path

import pqlog
import sigs
from common import RESULTS, environment
from fabric_block import Block, data_hash, header_hash

REAL_BLOCKS = [
    ("am-unified/mychannel", "~/am-unified/results/phase12-20260812T032452Z/config/config_block_10ms.pb"),
    ("am-unified/mychannel-50ms", "~/am-unified/results/phase12-20260812T032452Z/config/config_block_50ms.pb"),
    ("am-unified/mychannel-restored", "~/am-unified/results/phase12-20260812T032452Z/config/config_block_restored.pb"),
    ("am-unified/amchannel-genesis", "~/am-unified/network/genesis.block"),
    ("rg/rgchannel", "~/reputation-governance/phases/phase2-20260919T231715Z/snapshot/newest-Producer.block"),
]
rows: list[dict] = []


def row(rid, what, expected, observed, detail=""):
    ok = expected == observed
    rows.append({"id": rid, "check": what, "expected": expected, "observed": observed, "pass": ok, "detail": detail})
    print(f"  {'ok ' if ok else 'XX '}{rid:4s} {what:64s} {observed:10s} {detail}")


def anchor_entry(agent: sigs.Signer, agent_id: str, channel: str, number: int, prev: bytes, dhash: bytes):
    return pqlog.make_entry({"type": "FABRIC_ANCHOR", "agent": agent_id, "channel": channel, "number": number,
                             "previous_hash": prev.hex(), "data_hash": dhash.hex(),
                             "header_hash": header_hash(number, prev, dhash).hex()}, agent)


def verify_against_anchors(headers: list[tuple[int, bytes, bytes]], channel: str, state: pqlog.State):
    """A contiguous run of headers (number, prev, data_hash), oldest first.
    Returns (ok, covered_up_to, reason): links must hold, and every anchored
    block in the run must hash to its anchor. Blocks after the last anchor
    in the run are NOT covered."""
    last_cov = -1
    for i, (n, prev, dh) in enumerate(headers):
        h = header_hash(n, prev, dh)
        if i and prev != header_hash(*headers[i - 1]):
            return False, last_cov, f"block {n}: previous_hash does not link"
        a = state.anchors.get((channel, n))
        if a is not None:
            if a != h.hex():
                return False, last_cov, f"block {n}: header hash differs from its PQ anchor"
            last_cov = n
    return True, last_cov, "chain links and matches every anchor"


def synthetic_chain(n: int, seed: str = "rq1-anchor"):
    """Fabric-format headers; block data are synthetic envelopes."""
    chain, prev = [], b""
    for i in range(n):
        dh = data_hash([hashlib.sha256(f"{seed}/{i}/{j}".encode()).digest() for j in range(3)])
        chain.append((i, prev, dh))
        prev = header_hash(i, prev, dh)
    return chain


def rewrite(chain, at: int, seed: str):
    """Attacker replaces block `at` and re-links every later block (it can
    forge the classical signatures, but must keep the hash chain consistent)."""
    out = list(chain[:at])
    prev = header_hash(*out[-1]) if out else b""
    for i in range(at, len(chain)):
        dh = chain[i][2] if i != at else data_hash([hashlib.sha256(f"{seed}/forged".encode()).digest()])
        out.append((i, prev, dh))
        prev = header_hash(i, prev, dh)
    return out


def main() -> int:
    t0 = time.time()
    g = sigs.Signer.generate
    registrar, log_key = g("Ed25519+ML-DSA-65"), g("ML-DSA-44")
    agents = {org: g("Ed25519+ML-DSA-65") for org in ("Org1MSP", "Org4MSP")}
    policy = pqlog.Policy({registrar.public.hex()}, set(), set())
    log = pqlog.Log("pqcm.lab/fabric-anchors", log_key, policy)
    ids = {}
    for org, s in agents.items():
        ids[org] = pqlog.subject_id("anchor", s.public)
        idx, why = log.submit(pqlog.make_entry({"type": "ENROLL", "role": "anchor", "org": org,
                                                "subject_id": ids[org], "alg": s.alg, "pub": s.public.hex()}, registrar))
        assert idx is not None, why
    A1, A4 = ("Org1MSP", "Org4MSP")

    print("Part A  real blocks from our channels")
    for k, (ch, path) in enumerate(REAL_BLOCKS, 1):
        p = Path(path).expanduser()
        if not p.exists():
            row(f"A{k}", f"{ch}: file present", "yes", "no", str(p))
            continue
        b = Block.parse(p.read_bytes())
        sig_ok = all(s["ok"] for s in b.orderer_signatures()) if b.number else True
        idx, why = log.submit(anchor_entry(agents[A1], ids[A1], ch, b.number, b.previous_hash, b.data_hash))
        ok, cov, reason = verify_against_anchors([(b.number, b.previous_hash, data_hash(b.envelopes))], ch, log.state)
        what = "orderer signature verifies" if b.number else "genesis (unsigned)"
        row(f"A{k}", f"{ch} block {b.number}: {what}, anchored, re-verified",
            "ACCEPT", "ACCEPT" if (sig_ok and idx is not None and ok and cov == b.number) else "REJECT",
            b.header_hash.hex()[:16])
    # tamper with one real block: flip a byte inside its envelope
    ch, path = REAL_BLOCKS[0]
    b = Block.parse(Path(path).expanduser().read_bytes())
    env = bytearray(b.envelopes[0])
    env[len(env) // 2] ^= 1
    ok, _, reason = verify_against_anchors([(b.number, b.previous_hash, data_hash([bytes(env)]))], ch, log.state)
    row("A6", f"{ch}: one byte changed inside the anchored block", "REJECT", "ACCEPT" if ok else "REJECT", reason)

    print("\nPart B  synthetic Fabric-format chain, anchored every K blocks")
    N, K, CH = 230, 50, "synthetic/amchannel"
    chain = synthetic_chain(N)
    for n in range(K - 1, N, K):                               # anchors at 49, 99, 149, 199
        assert log.submit(anchor_entry(agents[A1], ids[A1], CH, n, chain[n][1], chain[n][2]))[0] is not None
    last_anchor = max(n for (c, n) in log.state.anchors if c == CH)
    ok, cov, reason = verify_against_anchors(chain, CH, log.state)
    row("B1", f"honest chain of {N} blocks vs anchors every {K}", "ACCEPT", "ACCEPT" if ok else "REJECT",
        f"covered up to block {cov}")
    for rid, at in (("B2", 120), ("B3", 190), ("B4", 5)):
        ok, _, reason = verify_against_anchors(rewrite(chain, at, rid), CH, log.state)
        row(rid, f"Q-day rewrite of block {at}, all later blocks re-linked", "DETECTED",
            "MISSED" if ok else "DETECTED", reason)
    ok, cov, reason = verify_against_anchors(rewrite(chain, 215, "B5"), CH, log.state)
    row("B5", f"rewrite of block 215, after the last anchor ({last_anchor})", "MISSED",
        "MISSED" if ok else "DETECTED", "exposure window = one anchoring interval")
    # a second organization anchors a forked block 149: kept as evidence
    forged = rewrite(chain, 140, "fork")
    idx, why = log.submit(anchor_entry(agents[A4], ids[A4], CH, 149, forged[149][1], forged[149][2]))
    row("B6", "another org anchors a different block 149 (fork)", "RECORDED",
        "RECORDED" if idx is not None and log.state.forks else "LOST", why)
    bad = anchor_entry(agents[A1], ids[A1], CH, 229, chain[229][1], chain[229][2])
    bad["statement"]["header_hash"] = "00" * 32
    bad = pqlog.make_entry(bad["statement"], agents[A1])
    row("B7", "anchor whose header_hash does not match its fields", "REJECT",
        "ACCEPT" if log.submit(bad)[0] is not None else "REJECT")
    stale = anchor_entry(agents[A1], ids[A1], CH, 100, chain[100][1], chain[100][2])
    row("B8", "agent anchors an older block than its last anchor", "REJECT",
        "ACCEPT" if log.submit(stale)[0] is not None else "REJECT")
    rogue = g("Ed25519+ML-DSA-65")
    row("B9", "unenrolled agent submits an anchor", "REJECT",
        "ACCEPT" if log.submit(anchor_entry(rogue, pqlog.subject_id("anchor", rogue.public), CH, 229,
                                            chain[229][1], chain[229][2]))[0] is not None else "REJECT")

    # Part C: cost (computed from the measured entry size)
    entry = anchor_entry(agents[A1], ids[A1], CH, 229, chain[229][1], chain[229][2])
    size_json = len(pqlog.entry_bytes(entry))
    size_min = len(pqlog.canonical(entry["statement"])) + 3373       # statement + hybrid signature, key by reference
    cost = []
    for label, sec in (("every 10 s", 10), ("every minute", 60), ("every 10 min", 600), ("every hour", 3600)):
        per_year = 365 * 24 * 3600 // sec
        cost.append({"interval": label, "anchors_per_year": per_year,
                     "MB_per_year_json_hex": round(per_year * size_json / 1e6, 1),
                     "MB_per_year_compact": round(per_year * size_min / 1e6, 1)})
    print(f"\nPart C  anchor entry {size_json} B as JSON with hex (this PoC), ~{size_min} B compact")
    for c in cost:
        print(f"  {c['interval']:12s} {c['anchors_per_year']:>9,} anchors/yr  {c['MB_per_year_json_hex']:>8} MB/yr (PoC)"
              f"  {c['MB_per_year_compact']:>7} MB/yr (compact)")

    passed = sum(r["pass"] for r in rows)
    print(f"\n{passed}/{len(rows)} as expected; {time.time() - t0:.1f} s")
    out = {"generated": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "environment": environment(), "rows": rows,
           "forks_recorded": log.state.forks, "anchor_entry_bytes": {"json_hex": size_json, "compact_estimate": size_min},
           "cost": cost, "notes": "Part A uses real blocks; Part B header hashes use Fabric's exact format over "
                                  "synthetic block data. Cost is computed from the measured entry size, not measured "
                                  "over a year. Compact = statement + hybrid signature, signer key by reference."}
    stamp = time.strftime("%Y%m%d-%H%M%S")
    md = ["# Fabric anchoring in the PQ log (offline part of RQ1)", "", out["notes"], "",
          "| | Check | Expected | Observed | Detail |", "|---|---|---|---|---|"]
    md += [f"| {r['id']} | {r['check']} | {r['expected']} | {r['observed']} | {r['detail']} |" for r in rows]
    md += ["", f"Anchor entry: {size_json} B as JSON/hex in this PoC; about {size_min} B compact.", "",
           "| Interval | Anchors per year | MB per year (PoC JSON) | MB per year (compact) |", "|---|---:|---:|---:|"]
    md += [f"| {c['interval']} | {c['anchors_per_year']:,} | {c['MB_per_year_json_hex']} | {c['MB_per_year_compact']} |"
           for c in cost]
    md += ["", "One anchor covers every earlier block through the previous_hash chain, so the interval sets the exposure "
           "window (B5), not the coverage.", ""]
    for name in (f"anchor_{stamp}", "anchor_latest"):
        (RESULTS / f"{name}.json").write_text(json.dumps(out, indent=1))
        (RESULTS / f"{name}.md").write_text("\n".join(md) + "\n")
    return 0 if passed == len(rows) else 1


if __name__ == "__main__":
    sys.exit(main())
