# RQ3: legacy migration and the technical-evidence mapping

*3 December 2026. Companion to the evidence-renewal study (RQ3). The mapping table itself is generated and checked by
`poc/audit.py` into [results/audit_latest.md](results/audit_latest.md); this file holds the narrative and the parts
no test can check.*

**This is a technical-evidence mapping, not a compliance assessment.** Only an assessor grants compliance.
IEC 62443-3-3, AS9100D and ISO 13485 are paywalled. Their rows cite clause numbers and titles and should be checked
against the licensed text. FDA 21 CFR Part 11 and the EU Cyber Resilience Act were checked against published text
(sources at the end).

---

## 1. How the mapping is kept honest

`poc/audit.py` holds one row per requirement: framework, clause, what it asks, our mechanism, and the IDs of the test
rows that demonstrate it (for example `rq1:O4`, the split-view attack). On every run it reads the latest result files
and marks each row:

- **DEMONSTRATED**: every referenced test row passed;
- **FAIL**: a referenced row failed or is missing;
- **GAP**: a measured or known shortfall, stated rather than hidden;
- **PENDING**: needs hardware, the testbed or a vendor.

The audit was checked against itself. A reference to a non-existent row is caught, and flipping the Q-day archive
test (`demo:C3b`) to failed turns FDA Part 11 §11.10(c) into FAIL.

Current result (`results/audit_latest.md`): **32 requirements: 28 demonstrated, 3 gaps, 1 pending, 0 failures.**

| Status | Requirement | Why |
|---|---|---|
| GAP | IEC 62443-3-3 SR 4.1, client hop | The Node 18 SDK to peer hop negotiates classical x25519 (measured), so client-submitted private data is exposed to harvest-now-decrypt-later |
| GAP | EU CRA Annex I Part I (2)(c) / Part II (7) | Printer firmware updates are signed with classical ECDSA (§2 below) |
| GAP | CNSA 2.0 firmware signing | LMS/XMSS not used by the vendor |
| PENDING | IEC 62443-3-3 SR 1.8 | PQ certificates in Fabric's MSP are not released yet |

---

## 2. CORE One firmware root of trust (desk inventory)

**What we know, from Prusa's public sources:**

- The bootloader accepts only signed official firmware. Running anything else requires irreversibly breaking the
  xBuddy board's security tab (Prusa help centre).
- Firmware is packaged as `.bbf` by `utils/pack_fw.py` in the open-source Prusa-Firmware-Buddy repository. The script
  signs the firmware body with **ECDSA over SHA-256** using the Python `ecdsa` library (`key.sign(bin_data_fw_only,
  hashfunc=sha256)`), and writes a **64-byte raw signature**, then a 32-byte SHA-256 digest, then the firmware.
- A 64-byte raw (r‖s) signature implies a 256-bit curve. **The curve itself is not public:** it comes from Prusa's
  private key file, and the bootloader, which holds the public key, is closed source. Upstream's build script just
  accepts a PEM key.

**What this means.** The printer's firmware root of trust is classical. After Q-day, an attacker who derives Prusa's
private key from the public key in the bootloader could sign firmware the printer accepts. That firmware could, for
example, misreport temperatures to the recorder or alter toolpaths. Every telemetry-level control in this program
assumes the printer's firmware is genuine.

**The migration deadline.** A post-quantum verifier can only be installed safely through the existing, classically
signed update channel. That works only while the classical key is still unforgeable:

1. the vendor ships a firmware or bootloader update that adds a PQ verifier (ML-DSA, or LMS/XMSS per CNSA 2.0),
   signed under the current ECDSA key;
2. it must carry anti-rollback (a monotonic version), or an attacker re-installs the classical-only bootloader;
3. all of this must happen **before** Q-day. After it, an attacker can sign a forged "PQ verifier" with the same
   classical key.

This is the same logic as evidence renewal (`results/renewal_latest.md`, row R7: renewal after retirement fails).

**Open items (need the printer or Prusa):**

- the curve and the public key in the CORE One bootloader;
- whether a signed firmware package can replace the bootloader (this decides whether migration is possible at all);
- whether the bootloader enforces anti-rollback.

---

## 3. What a vendor-neutral recorder can do meanwhile

Until printer firmware is PQ-signed, the recorder (Pi 5 + TPM) can:

- hash the firmware image it observes (the `.bbf` SHA-256) into every job statement, so the evidence records
  which firmware produced the telemetry;
- anchor that hash in the witnessed log at install time, before Q-day. A later forged firmware would then
  differ from the anchored value, even if its ECDSA signature verifies.

This narrows the gap; it does not close it. A compromised firmware can still lie about what it is running.

---

## 4. Sources

- FDA 21 CFR 11.10: [Cornell LII](https://www.law.cornell.edu/cfr/text/21/11.10) (eCFR redirected to a bot check, which was not bypassed)
- EU Cyber Resilience Act Annex I: [streamlex.eu](https://streamlex.eu/annexes/cra-en-annex-i/); dates (Art. 71): [aiact-info.eu](https://www.aiact-info.eu/regulation/CRA/article/71/entry-into-force-and-application), [Wikipedia](https://en.wikipedia.org/wiki/Cyber_Resilience_Act)
- IEC 62443-3-3 requirement numbering: [governancedocs.com](https://governancedocs.com/iec-62443-3-3/), [IEC preview](https://webstore.iec.ch/en/iec_catalog/product/preview/?id=L3B1Yi9wZGYvcHJldmlldy9pbmZvX2llYzYyNDQzLTMtM3tlZDEuMH1iLnBkZg%3D%3D)
- AS9100D / ISO 13485 baseline: Electronics 2026, 15(21), 5086, table "Provenance mechanisms against traceability requirements"
- CNSA 2.0 dates: NSA advisory PP-26-4956 summary, [Quantum Computing Report](https://quantumcomputingreport.com/nsa-advises-immediate-acceleration-of-post-quantum-cryptography-transition-ahead-of-2027-cnsa-2-0-procurement-mandate/)
- Prusa: [Signature verification failed (CORE One)](https://help.prusa3d.com/article/signature-verification-failed-31606-core-one-35606-core-one-l-36606-core-one-indx-26606-mk4s-13606-mk4-27606-mk3-9s-21606-mk3-9-28606-mk3-5s-23606-mk3-5_401109), [Prusa-Firmware-Buddy](https://github.com/prusa3d/Prusa-Firmware-Buddy) (`utils/pack_fw.py`, `utils/build.py`)
