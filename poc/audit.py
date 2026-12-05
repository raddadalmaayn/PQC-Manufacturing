"""RQ3: control mapping backed by technical evidence, checked automatically.

Each row maps a requirement (IEC 62443-3-3, FDA 21 CFR Part 11, AS9100D /
ISO 13485, EU Cyber Resilience Act, CNSA 2.0, EU Digital Product Passport) to
the mechanism in this repository and to the test rows that demonstrate it.
The audit reads the latest result files and marks each row:
  DEMONSTRATED  every referenced test row passed
  FAIL          a referenced test row failed or is missing
  GAP           a measured or known shortfall (stated, not hidden)
  PENDING       needs hardware, the testbed or a vendor
  N/A           not applicable to this system, with the reason
This is a technical-evidence mapping, not a compliance assessment: only an
assessor grants compliance. IEC 62443-3-3, AS9100D and ISO 13485 are paywalled;
their rows cite clause numbers and titles and should be checked against the
licensed text.

Run:  python3 poc/audit.py [--run]     (--run re-executes the fast suites first)
"""
from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path

from common import RESULTS, ROOT

FAST_SUITES = ["test_merkle.py", "demo.py", "rq1.py", "anchor.py", "renewal.py"]


def load(name):
    p = RESULTS / f"{name}_latest.json"
    return json.loads(p.read_text()) if p.exists() else None


def evidence_lookup():
    """Map 'suite:ID' -> (pass, short description)."""
    ev = {}
    d = load("demo")
    if d:
        for r in d["rows"]:
            ev[f"demo:{r['id']}"] = (r["pass"], r["scenario"])
    r1 = load("rq1")
    if r1:
        for r in r1["operator_attacks"]["rows"] + r1["censorship"]["rows"]:
            ev[f"rq1:{r['id']}"] = (r["pass"], r.get("attack") or r.get("case"))
        fe = r1["functional_equivalence"]
        ev["rq1:EQ"] = (fe["identical"], f"identical admission verdicts on {fe['probes']} probes")
    for suite in ("anchor", "renewal"):
        x = load(suite)
        if x:
            for r in x["rows"]:
                ev[f"{suite}:{r['id']}"] = (r["pass"], r["check"])
    gi = load("go_interop")
    if gi:
        ev["go:P2G"] = (all(r["pass"] for r in gi["python_to_go"]), f"Python->Go {len(gi['python_to_go'])} vectors")
        ev["go:G2P"] = (all(r["pass"] for r in gi["go_to_python"]), f"Go->Python {len(gi['go_to_python'])} vectors")
    ob = load("optionb_tls")
    if ob:
        fab = [c for c in ob["connections"] if "Fabric CLI" in c["label"] and "cross-machine" in c["label"]]
        sdk = [c for c in ob["connections"] if c["label"].startswith("Node SDK")]
        ev["tls:FABRIC"] = (bool(fab) and all(c.get("selected_group") == "X25519MLKEM768" for c in fab),
                            "Fabric-to-Fabric TLS selects X25519MLKEM768")
        ev["tls:SDK"] = (bool(sdk) and all(c.get("selected_group") == "x25519" for c in sdk),
                         "Node SDK hop selects classical x25519 (measured gap)")
    net = load("rq1_net")
    if net:
        ev["net:ERR0"] = (all(c["errors"] == 0 for c in net["configs"]),
                          f"distributed log, {sum(c['ok'] for c in net['configs'])} ops, 0 errors")
    live = load("anchor_live")
    if live and not live.get("offline"):
        ev["live:ANCHOR"] = (all(r["pass"] for r in live["rows"]),
                             f"live amchannel anchored: {sum(r['pass'] for r in live['rows'])}/{len(live['rows'])} checks")
    rq2 = load("rq2_replay")
    if rq2:
        ev["rq2:PROOFS"] = (all(r["proof_ok"] for r in rq2["results"]),
                            f"{len(rq2['results'])} replay configurations, every proof checked")
    bench = load("bench")
    if bench:
        ev["bench:HPKE"] = (any(s["suite"] == "cnsa-1024" for s in bench["sealing"]), "ML-KEM-1024+P-384 suite measured")
    return ev


# (framework, clause, what it asks, our mechanism, evidence refs, static status or None, note)
MAP = [
    ("IEC 62443-3-3", "SR 1.2", "Software process and device identification and authentication",
     "Devices enrolled by a registrar; job statements accepted only from enrolled, unrevoked device keys",
     ["demo:C8", "demo:C9", "anchor:B9"], None, ""),
    ("IEC 62443-3-3", "SR 1.8", "Public key infrastructure certificates",
     "Log uses raw keys pinned by enrolment; Fabric MSP certificates remain ECDSA",
     [], "PENDING", "PQ X.509 in Fabric MSP not yet released (fabric-lib-go BCCSP only)"),
    ("IEC 62443-3-3", "SR 1.9", "Strength of public key authentication",
     "Hybrid Ed25519+ML-DSA-65 device signatures; both parts required; anti-stripping; same in Go 1.27",
     ["demo:C4a", "demo:C4b", "demo:C5a", "demo:C5b", "go:P2G", "go:G2P"], None, ""),
    ("IEC 62443-3-3", "SR 2.8", "Auditable events",
     "Every enrolment, job, rating, anchor and archive is a signed log entry", ["rq1:O0", "rq1:EQ"], None, ""),
    ("IEC 62443-3-3", "SR 2.11", "Timestamps",
     "Quorum of witness cosignature times; readers require fresh cosignatures; no back-dating",
     ["renewal:R10", "rq1:O3", "renewal:R9", "renewal:W8", "renewal:W10"], None,
     "Relies on witness-key theft being published (renewal:W9 is the stated limitation)"),
    ("IEC 62443-3-3", "SR 3.1", "Communication integrity",
     "Statements carry their own signatures; transport TLS key exchange measured",
     ["tls:FABRIC", "net:ERR0"], None, "Integrity rests on signatures; TLS measured for confidentiality, see SR 4.1"),
    ("IEC 62443-3-3", "SR 3.4", "Software and information integrity",
     "Signed statements, evidence hashes, inclusion proofs; firmware integrity rests on the vendor's ECDSA bootloader",
     ["demo:C1", "demo:C2", "rq1:O1"], None, "Firmware side: see the CRA Part II(7) row"),
    ("IEC 62443-3-3", "SR 3.9", "Protection of audit information",
     "Witnessed log: deletion, rollback, split view and hidden entries detected; Fabric history anchored",
     ["rq1:O2", "rq1:O3", "rq1:O4", "rq1:O5", "anchor:B2", "anchor:B3", "anchor:B4", "live:ANCHOR"], None, ""),
    ("IEC 62443-3-3", "SR 4.1", "Information confidentiality",
     "HPKE ML-KEM-768+X25519 sealing of evidence; TLS between Fabric components is hybrid",
     ["demo:B10", "demo:C17", "demo:C18", "demo:C19", "tls:FABRIC"], None, ""),
    ("IEC 62443-3-3", "SR 4.1 (gap)", "Information confidentiality: client hop",
     "Node 18 SDK to peer negotiates classical x25519 (harvest-now-decrypt-later exposure)",
     ["tls:SDK"], "GAP", "Fix measured: a Go 1.27 client negotiates X25519MLKEM768 with the peers "
     "(results/optionb_tls_goclient_latest.json); the deployed Node 18 SDK still needs replacing"),
    ("IEC 62443-3-3", "SR 4.3", "Use of cryptography",
     "FIPS 203/204/205 portfolio with algorithm diversity (SCOPE §2); crypto inventory (REPORT §2); "
     "evidence survives an unannounced lattice break through SLH-DSA",
     ["go:P2G", "bench:HPKE", "renewal:R12", "renewal:R14", "renewal:R16"], None, ""),
    ("IEC 62443-3-3", "SR 6.1", "Audit log accessibility",
     "Any auditor replays the log and recomputes registry and reputation", ["demo:B9", "rq1:O5"], None, ""),
    ("21 CFR Part 11", "11.10(a)", "Validation; ability to detect invalid or altered records",
     "Scripted test suites (run.sh) with tamper rows", ["demo:C1", "demo:C2", "rq1:O1", "anchor:A6", "renewal:R8"],
     None, "PoC-level; formal computerized-system validation is out of scope"),
    ("21 CFR Part 11", "11.10(b)", "Accurate and complete copies of records",
     "Entries plus inclusion proofs reproduce the signed checkpoint; replay reproduces state",
     ["demo:B8", "demo:B9", "rq1:O5"], None, ""),
    ("21 CFR Part 11", "11.10(c)", "Protection of records throughout the retention period",
     "PQ archive of legacy records; evidence renewal across algorithm retirements, a lattice break "
     "and witness-key rotation or compromise",
     ["demo:A1", "demo:C3b", "renewal:R2", "renewal:R4", "renewal:R6", "renewal:R7", "renewal:R12",
      "renewal:R14", "renewal:W3", "renewal:W5"], None, ""),
    ("21 CFR Part 11", "11.10(e)", "Secure, time-stamped audit trails; changes do not obscure prior records",
     "Append-only witnessed log; witnessed time; rewrites and rollbacks detected",
     ["rq1:O2", "rq1:O3", "rq1:O4", "renewal:R10"], None, ""),
    ("21 CFR Part 11", "11.10(f)", "Operational checks enforcing permitted sequencing",
     "Lifecycle rules: certified design before job, one job per asset, no replay",
     ["demo:C6", "demo:C7", "demo:C10"], None, "Live job-open-before-print is the JMMP T2+L recorder"),
    ("21 CFR Part 11", "11.10(h)", "Device checks for the validity of data input sources",
     "Device registry (enrolled, revoked); TPM-bound key at T3 is still ECDSA",
     ["demo:C8", "demo:C9"], None, "PQ T3 pending (TPM-sealed ML-DSA seed; SLB 9672 has no ML-DSA keys)"),
    ("21 CFR Part 11", "11.30", "Open systems: encryption and digital signature standards",
     "ML-KEM sealing and ML-DSA signatures (FIPS 203/204)", ["demo:B10", "demo:C4a", "go:P2G"], None, ""),
    ("21 CFR Part 11", "11.70", "Signatures linked to records so they cannot be excised or copied",
     "Signed statement binds asset, design and evidence hash; replay onto another asset refused",
     ["demo:C6", "rq1:EQ"], None, "Device signatures support record integrity; Part 11 e-signatures of people are separate"),
    ("AS9100D", "8.5.2", "Identification and traceability",
     "Extends the Electronics mapping: hybrid-signed job statements bound to asset and design; Fabric anchoring",
     ["demo:B1", "demo:C10", "anchor:B1"], None, "Electronics 2026, Table (regmap) is the classical baseline"),
    ("ISO 13485:2016", "7.5.9", "Traceability (medical devices)",
     "Same mechanisms as AS9100D 8.5.2, plus long-term renewal for implant-lifetime records",
     ["demo:B1", "renewal:R6"], None, ""),
    ("EU CRA Annex I", "Part I (2)(d)", "Protection from unauthorised access",
     "Enrolment, signed statements, witness quorum", ["demo:C8", "rq1:O4"], None, ""),
    ("EU CRA Annex I", "Part I (2)(e)", "Confidentiality by state-of-the-art encryption",
     "HPKE ML-KEM sealing; Fabric TLS hybrid", ["demo:B10", "tls:FABRIC"], None, "Client hop gap: see SR 4.1 (gap)"),
    ("EU CRA Annex I", "Part I (2)(f)", "Integrity of data, commands, programs and configuration; report corruptions",
     "Signed statements; witnesses refuse inconsistent checkpoints; conflicting anchors kept as fork evidence",
     ["rq1:O1", "rq1:O4", "anchor:B6"], None, ""),
    ("EU CRA Annex I", "Part I (2)(l)", "Record and monitor relevant internal activity",
     "The witnessed log is the activity record", ["rq1:O0", "net:ERR0"], None, ""),
    ("EU CRA Annex I", "Part I (2)(c) / Part II (7)", "Security updates and their secure distribution",
     "CORE One firmware is ECDSA + SHA-256 signed (classical); migration must be signed under the old key before Q-day",
     [], "GAP", "Vendor-side; see the firmware inventory in RQ3_MAPPING.md"),
    ("CNSA 2.0", "Signatures", "ML-DSA-87 for signatures",
     "ML-DSA-87 supported (archive root, renewal); devices currently ML-DSA-65",
     ["renewal:R4", "go:P2G"], None, "Switch devices to ML-DSA-87 only where a contract requires CNSA 2.0"),
    ("CNSA 2.0", "Key establishment", "ML-KEM-1024", "HPKE ML-KEM-1024+P-384 suite measured", ["bench:HPKE"], None, ""),
    ("CNSA 2.0", "Firmware signing", "LMS/XMSS for software and firmware signing",
     "Not implemented here; CORE One firmware uses ECDSA", [], "GAP", "Vendor-side; NSS acquisitions from 1 Jan 2027"),
    ("EU DPP (ESPR)", "Forward-looking", "Authentic product data available over the product lifetime",
     "PQ-signed statements, anchoring and evidence renewal", ["renewal:R6", "anchor:B1"], None,
     "AM parts are not yet a DPP product group"),
    ("High-rate telemetry", "RQ2", "Attest in-situ monitoring data used for qualification",
     "Merkle-batched checkpoints on real 100 kHz / 10 kHz NIST data", ["rq2:PROOFS"], None,
     "Pi 5 timings and live prints pending (hardware)"),
]


def main() -> int:
    if "--run" in sys.argv:
        for s in FAST_SUITES:
            r = subprocess.run([sys.executable, str(ROOT / "poc" / s)], capture_output=True, text=True)
            print(f"  ran {s}: exit {r.returncode}")
    ev = evidence_lookup()
    rows, counts = [], {}
    for fw, clause, asks, mech, refs, static, note in MAP:
        missing = [r for r in refs if r not in ev]
        failed = [r for r in refs if r in ev and not ev[r][0]]
        if static:
            status = static
        elif missing or failed:
            status = "FAIL"
        else:
            status = "DEMONSTRATED"
        counts[status] = counts.get(status, 0) + 1
        rows.append({"framework": fw, "clause": clause, "asks": asks, "mechanism": mech, "evidence": refs,
                     "status": status, "missing": missing, "failed": failed, "note": note})
    order = ["DEMONSTRATED", "GAP", "PENDING", "N/A", "FAIL"]
    summary = ", ".join(f"{counts[k]} {k}" for k in order if k in counts)
    print(f"{len(rows)} mapped requirements: {summary}")
    for r in rows:
        if r["status"] in ("FAIL",):
            print(f"  FAIL {r['framework']} {r['clause']}: missing {r['missing']} failed {r['failed']}")
    md = [f"# RQ3 control mapping, checked against the evidence ({time.strftime('%Y-%m-%d %H:%M')})", "",
          "Technical-evidence mapping, **not a compliance assessment**: only an assessor grants compliance. "
          "IEC 62443-3-3, AS9100D and ISO 13485 are paywalled; their rows cite clause numbers and titles and should be "
          "checked against the licensed text. Evidence IDs refer to rows in `results/<suite>_latest.json` "
          "(demo, rq1, anchor, renewal) or to whole-suite checks (go, tls, net, rq2, bench).", "",
          f"**{len(rows)} requirements: {summary}.**", "",
          "| Framework | Clause | Requirement | Our mechanism | Evidence | Status | Note |", "|---|---|---|---|---|---|---|"]
    for r in rows:
        md.append(f"| {r['framework']} | {r['clause']} | {r['asks']} | {r['mechanism']} | "
                  f"{', '.join(r['evidence']) or '—'} | **{r['status']}** | {r['note']} |")
    out = {"generated": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "summary": counts, "rows": rows,
           "evidence_available": sorted(ev)}
    stamp = time.strftime("%Y%m%d-%H%M%S")
    for name in (f"audit_{stamp}", "audit_latest"):
        (RESULTS / f"{name}.json").write_text(json.dumps(out, indent=1))
        (RESULTS / f"{name}.md").write_text("\n".join(md) + "\n")
    return 1 if counts.get("FAIL") else 0


if __name__ == "__main__":
    sys.exit(main())
