"""RQ1, testbed part: anchor the live amchannel history in the PQ log.

Read-only on the testbed: it uses the same queries as the lab show
(`peer channel getinfo` and `qscc GetBlockByNumber`) inside a peer container on
D1, over SSH. For a window of the newest blocks it checks:
  - every orderer signature (byte-exact header encoding),
  - every data hash,
  - the previous-hash links across the window,
  - our header hash of the newest two blocks against the currentBlockHash and
    previousBlockHash that Fabric itself reports;
then anchors the newest header in a PQ log (hybrid-signed FABRIC_ANCHOR),
checks that the anchor covers the whole window, and shows that changing one
byte in a window block breaks the link to the anchor.

  python3 poc/anchor_live.py                       # live, needs the lab network
  python3 poc/anchor_live.py --offline FILE.block  # code-path test on saved blocks
"""
from __future__ import annotations

import base64
import json
import re
import subprocess
import sys
import time
from pathlib import Path

import labcfg
import pqlog
import sigs
from anchor import anchor_entry, verify_against_anchors
from common import RESULTS, environment
from fabric_block import Block, data_hash, header_hash

_LAB = labcfg.load()          # D1 address, user and SSH key: poc/lab.env (see lab.env.example)
HOST = f"{_LAB.get('PQCM_USER', '')}@{_LAB.get('PQCM_D1', '')}"
KEY = _LAB.get("PQCM_SSH_KEY", str(Path.home() / ".ssh/id_ed25519"))
PEER, CHANNEL, WINDOW = "peer0.org1.example.com", "amchannel", 20


def remote(cmd: str) -> str:
    r = subprocess.run(["ssh", "-n", "-i", KEY, "-o", "ConnectTimeout=6", "-o", "BatchMode=yes", HOST, cmd],
                       capture_output=True, text=True, timeout=120)
    if r.returncode:
        raise RuntimeError(f"remote command failed: {r.stderr.strip()[:200]}")
    return r.stdout


def getinfo() -> dict:
    out = remote(f"docker exec {PEER} peer channel getinfo -c {CHANNEL} 2>&1")
    m = re.search(r"Blockchain info: (\{.*\})", out)
    if not m:
        raise RuntimeError(f"unexpected getinfo output: {out[-200:]}")
    return json.loads(m.group(1))


def fetch(n: int) -> bytes:
    out = remote(f"docker exec {PEER} peer chaincode query -C {CHANNEL} -n qscc --hex "
                 f"-c '{{\"Args\":[\"GetBlockByNumber\",\"{CHANNEL}\",\"{n}\"]}}' 2>/dev/null | tail -1")
    return bytes.fromhex(out.strip())


def main() -> int:
    offline = "--offline" in sys.argv
    rows = []

    def row(rid, check, ok, detail=""):
        rows.append({"id": rid, "check": check, "pass": bool(ok), "detail": detail})
        print(f"  {'ok ' if ok else 'XX '}{rid:4s} {check:66s} {detail}")

    if offline:
        files = [a for a in sys.argv[1:] if not a.startswith("--")]
        blocks = [Block.parse(Path(f).read_bytes()) for f in files]
        info, source = None, f"offline: {len(files)} saved block files (not consecutive)"
    else:
        info = getinfo()
        h = int(info["height"])
        nums = range(max(0, h - WINDOW), h)
        t0 = time.time()
        blocks = [Block.parse(fetch(n)) for n in nums]
        source = f"live {CHANNEL} via {PEER} on D1, blocks {nums[0]}..{nums[-1]} " \
                 f"(height {h}), fetched in {time.time() - t0:.1f} s"
    print(source)

    signed = [b for b in blocks if b.number > 0]
    sig_ok = all(s["ok"] for b in signed for s in b.orderer_signatures()) and \
        all(b.orderer_signatures() for b in signed)
    signers = sorted({f"{s['mspid']} ({s['detail'].split(',')[0]})" for b in signed for s in b.orderer_signatures()})
    row("L1", f"orderer signatures verify on all {len(signed)} signed blocks", sig_ok, "; ".join(signers))
    row("L2", f"data hash matches the envelopes in all {len(blocks)} blocks", all(b.data_hash_ok() for b in blocks))
    if info:
        links = all(blocks[i].previous_hash == blocks[i - 1].header_hash for i in range(1, len(blocks)))
        row("L3", f"previous-hash links hold across the {len(blocks)}-block window", links)
        cur = base64.b64decode(info["currentBlockHash"])
        prev = base64.b64decode(info["previousBlockHash"])
        row("L4", "our header hash of the newest block = Fabric's currentBlockHash", blocks[-1].header_hash == cur,
            cur.hex()[:16])
        row("L5", "our header hash of the block before = Fabric's previousBlockHash", blocks[-2].header_hash == prev,
            prev.hex()[:16])

    # anchor in a PQ log
    g = sigs.Signer.generate
    registrar, agent = g("Ed25519+ML-DSA-65"), g("Ed25519+ML-DSA-65")
    log = pqlog.Log("pqcm.lab/fabric-anchors-live", g("ML-DSA-44"), pqlog.Policy({registrar.public.hex()}, set(), set()))
    aid = pqlog.subject_id("anchor", agent.public)
    log.submit(pqlog.make_entry({"type": "ENROLL", "role": "anchor", "org": "Org1MSP", "subject_id": aid,
                                 "alg": agent.alg, "pub": agent.public.hex()}, registrar))
    targets = blocks if not info else [blocks[-1]]
    ok_all = True
    for b in targets:
        ch = CHANNEL if info else f"offline/{b.number}"
        idx, why = log.submit(anchor_entry(agent, aid, ch, b.number, b.previous_hash, b.data_hash))
        ok_all &= idx is not None
    row("L6", f"{len(targets)} anchor statement(s) admitted by the PQ log", ok_all)
    if info:
        hdrs = [(b.number, b.previous_hash, data_hash(b.envelopes)) for b in blocks]
        ok, cov, why = verify_against_anchors(hdrs, CHANNEL, log.state)
        row("L7", f"one anchor on block {blocks[-1].number} covers all {len(blocks)} window blocks", ok and cov == blocks[-1].number, why)
        mid = len(blocks) // 2
        env = bytearray(blocks[mid].envelopes[0])
        env[len(env) // 2] ^= 1
        bad = list(hdrs)
        bad[mid] = (hdrs[mid][0], hdrs[mid][1], data_hash([bytes(env)] + blocks[mid].envelopes[1:]))
        ok, _, why = verify_against_anchors(bad, CHANNEL, log.state)
        row("L8", f"one byte changed in block {blocks[mid].number}: caught", not ok, why)
    else:
        for b in targets:
            ok, cov, why = verify_against_anchors([(b.number, b.previous_hash, data_hash(b.envelopes))],
                                                  f"offline/{b.number}", log.state)
            ok_all &= ok and cov == b.number
        row("L7", "each saved block re-verifies against its anchor (links need consecutive blocks: live only)", ok_all)

    passed = sum(r["pass"] for r in rows)
    print(f"{passed}/{len(rows)} checks passed")
    out = {"generated": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "source": source, "offline": offline,
           "environment": environment(), "rows": rows,
           "blocks": [{"number": b.number, "header_hash": b.header_hash.hex(), "envelopes": len(b.envelopes)} for b in blocks]}
    stamp = time.strftime("%Y%m%d-%H%M%S")
    names = [f"anchor_live_offline_{stamp}"] if offline else [f"anchor_live_{stamp}", "anchor_live_latest"]
    md = [f"# Live Fabric anchoring ({out['generated']})", "", source, "", "| | Check | Result | Detail |", "|---|---|---|---|"]
    md += [f"| {r['id']} | {r['check']} | {'pass' if r['pass'] else 'FAIL'} | {r['detail']} |" for r in rows]
    for name in names:
        (RESULTS / f"{name}.json").write_text(json.dumps(out, indent=1))
        (RESULTS / f"{name}.md").write_text("\n".join(md) + "\n")
    return 0 if passed == len(rows) else 1


if __name__ == "__main__":
    sys.exit(main())
