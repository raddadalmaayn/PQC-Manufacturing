"""Read a Hyperledger Fabric block and compute what Fabric's hash chain commits to.

  header_bytes()  ASN.1 DER of (number, previous_hash, data_hash), byte-exact with
                  Fabric's protoutil.BlockHeaderBytes
  header_hash()   SHA-256 of header_bytes: the value the next block's
                  previous_hash must equal, and what we anchor in the PQ log
  data_hash()     SHA-256 over the concatenated envelopes (protoutil.BlockDataHash)
  orderer_signatures()  verifies the orderer's ECDSA signature over
                  value || signature_header || header_bytes, which checks
                  header_bytes against a real block byte for byte

Minimal protobuf reader, no generated code. Fields used (fabric-protos common.proto):
  Block{1 header, 2 data, 3 metadata}  BlockHeader{1 number, 2 previous_hash, 3 data_hash}
  BlockData{1 repeated data}  BlockMetadata{1 repeated metadata}
  Metadata{1 value, 2 repeated signatures}  MetadataSignature{1 signature_header, 2 signature}
  SignatureHeader{1 creator}  SerializedIdentity{1 mspid, 2 id_bytes}

Run:  python3 poc/fabric_block.py FILE.block ...
"""
from __future__ import annotations

import hashlib
import sys
from dataclasses import dataclass, field

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec


# ---------------------------------------------------------------------------
# Protobuf wire format (only varint and length-delimited are needed)
# ---------------------------------------------------------------------------
def _varint(b: bytes, i: int) -> tuple[int, int]:
    v = shift = 0
    while True:
        c = b[i]
        v |= (c & 0x7F) << shift
        i += 1
        if not c & 0x80:
            return v, i
        shift += 7


def fields(b: bytes) -> list[tuple[int, int | bytes]]:
    out, i = [], 0
    while i < len(b):
        key, i = _varint(b, i)
        num, wt = key >> 3, key & 7
        if wt == 0:
            v, i = _varint(b, i)
        elif wt == 2:
            ln, i = _varint(b, i)
            v, i = b[i:i + ln], i + ln
        elif wt == 1:
            v, i = b[i:i + 8], i + 8
        elif wt == 5:
            v, i = b[i:i + 4], i + 4
        else:
            raise ValueError(f"unsupported wire type {wt}")
        out.append((num, v))
    return out


def first(fs, num, default=b""):
    return next((v for n, v in fs if n == num), default)


def every(fs, num):
    return [v for n, v in fs if n == num]


# ---------------------------------------------------------------------------
# ASN.1 DER for the header, as Go's encoding/asn1 writes it
# ---------------------------------------------------------------------------
def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _der_int(v: int) -> bytes:
    b = v.to_bytes(max(1, (v.bit_length() + 7) // 8), "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return b"\x02" + _der_len(len(b)) + b


def _der_octets(b: bytes) -> bytes:
    return b"\x04" + _der_len(len(b)) + b


def header_bytes(number: int, previous_hash: bytes, data_hash: bytes) -> bytes:
    body = _der_int(number) + _der_octets(previous_hash) + _der_octets(data_hash)
    return b"\x30" + _der_len(len(body)) + body


def header_hash(number: int, previous_hash: bytes, data_hash: bytes) -> bytes:
    return hashlib.sha256(header_bytes(number, previous_hash, data_hash)).digest()


def data_hash(envelopes: list[bytes]) -> bytes:
    return hashlib.sha256(b"".join(envelopes)).digest()


# ---------------------------------------------------------------------------
@dataclass
class Block:
    number: int
    previous_hash: bytes
    data_hash: bytes
    envelopes: list[bytes]
    metadata: list[bytes] = field(default_factory=list)

    @classmethod
    def parse(cls, raw: bytes) -> "Block":
        top = fields(raw)
        h = fields(first(top, 1))
        num = first(h, 1, 0)
        return cls(number=num if isinstance(num, int) else 0, previous_hash=first(h, 2), data_hash=first(h, 3),
                   envelopes=every(fields(first(top, 2)), 1), metadata=every(fields(first(top, 3)), 1))

    @property
    def header_hash(self) -> bytes:
        return header_hash(self.number, self.previous_hash, self.data_hash)

    def data_hash_ok(self) -> bool:
        return data_hash(self.envelopes) == self.data_hash

    def orderer_signatures(self) -> list[dict]:
        """Verify each signature in metadata[0] (SIGNATURES) over
        value || signature_header || header_bytes."""
        out = []
        if not self.metadata:
            return out
        md = fields(self.metadata[0])
        value = first(md, 1)
        hb = header_bytes(self.number, self.previous_hash, self.data_hash)
        for s in every(md, 2):
            sf = fields(s)
            sig_header, sig = first(sf, 1), first(sf, 2)
            ident = fields(first(fields(sig_header), 1))
            mspid, pem = first(ident, 1).decode(errors="replace"), first(ident, 2)
            ok, why = False, ""
            try:
                cert = x509.load_pem_x509_certificate(pem)
                cert.public_key().verify(sig, value + sig_header + hb, ec.ECDSA(hashes.SHA256()))
                ok, why = True, cert.subject.rfc4514_string()
            except InvalidSignature:
                why = "signature does not verify"
            except Exception as e:                     # not a cert we can use
                why = f"{type(e).__name__}"
            out.append({"mspid": mspid, "ok": ok, "detail": why})
        return out


def main() -> int:
    for path in sys.argv[1:]:
        try:
            b = Block.parse(open(path, "rb").read())
        except Exception as e:
            print(f"{path}: not a block ({type(e).__name__})")
            continue
        sigs = b.orderer_signatures()
        print(f"{path}\n  number {b.number}, envelopes {len(b.envelopes)}, data_hash ok: {b.data_hash_ok()}, "
              f"header_hash {b.header_hash.hex()[:16]}..")
        for s in sigs:
            print(f"  orderer signature {s['mspid']}: {'VERIFIES' if s['ok'] else 'fails'} ({s['detail']})")
        if not sigs:
            print("  no orderer signatures (genesis blocks are unsigned)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
