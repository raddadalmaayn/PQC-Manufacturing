"""Signature schemes for the post-quantum evidence layer.

Algorithms (all from pyca/cryptography, NIST FIPS 204 for ML-DSA):
  Ed25519, ES256 (ECDSA P-256, what the T3 TPM key uses), ML-DSA-44/65/87,
  and hybrid AND-composites "Ed25519+ML-DSA-xx". SLH-DSA (FIPS 205) is not in
  pyca/cryptography; slh.py provides it through Go/CIRCL (renewal.py only).

Hybrid rule: a composite signature verifies only if EVERY component verifies.
Both components sign the same message representative, which binds the
composite label and a domain context, so neither component can be stripped
off and presented as a standalone signature (anti-downgrade). This mirrors the
intent of IETF draft-ietf-lamps-pq-composite-sigs but is NOT its wire format.

Domain separation: every message is signed under a context string
(e.g. b"pqcm/statement/v1"). ML-DSA takes it natively (FIPS 204 ctx);
Ed25519/ECDSA get it as a prefix.
"""
from __future__ import annotations

from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa

_MLDSA = {
    "ML-DSA-44": (mldsa.MLDSA44PrivateKey, mldsa.MLDSA44PublicKey, 1312, 2420),
    "ML-DSA-65": (mldsa.MLDSA65PrivateKey, mldsa.MLDSA65PublicKey, 1952, 3309),
    "ML-DSA-87": (mldsa.MLDSA87PrivateKey, mldsa.MLDSA87PublicKey, 2592, 4627),
}
CLASSICAL = ("Ed25519", "ES256")
ALGORITHMS = ("Ed25519", "ES256", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
              "Ed25519+ML-DSA-44", "Ed25519+ML-DSA-65", "Ed25519+ML-DSA-87")
SLH = ("SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-128s")   # not in ALGORITHMS: needs the Go helper
QUANTUM_SAFE = {a: ("ML-DSA" in a) for a in ALGORITHMS} | {a: True for a in SLH}


def _composite_msg(alg: str, ctx: bytes, msg: bytes) -> bytes:
    return b"PQCM-COMPOSITE-v1\x00" + alg.encode() + b"\x00" + ctx + b"\x00" + msg


# ---------------------------------------------------------------------------
# Single-algorithm primitives
# ---------------------------------------------------------------------------
def _gen(alg: str):
    if alg == "Ed25519":
        return ed25519.Ed25519PrivateKey.generate()
    if alg == "ES256":
        return ec.generate_private_key(ec.SECP256R1())
    if alg in SLH:
        import slh
        return slh.PrivateKey.generate(alg)
    return _MLDSA[alg][0].generate()


def _pub_raw(alg: str, priv) -> bytes:
    if alg in SLH:
        return priv.public
    pub = priv.public_key()
    if alg == "ES256":
        return pub.public_bytes(serialization.Encoding.X962,
                                serialization.PublicFormat.CompressedPoint)
    return pub.public_bytes_raw()


def _sign(alg: str, priv, msg: bytes, ctx: bytes) -> bytes:
    if alg == "Ed25519":
        return priv.sign(ctx + b"\x00" + msg)
    if alg == "ES256":
        return priv.sign(ctx + b"\x00" + msg, ec.ECDSA(hashes.SHA256()))
    if alg in SLH:
        return priv.sign(msg, ctx)
    return priv.sign(msg, context=ctx)


def _verify(alg: str, pub: bytes, msg: bytes, sig: bytes, ctx: bytes) -> bool:
    if alg in SLH:
        import slh
        return slh.verify(alg, pub, msg, sig, ctx)
    try:
        if alg == "Ed25519":
            ed25519.Ed25519PublicKey.from_public_bytes(pub).verify(sig, ctx + b"\x00" + msg)
        elif alg == "ES256":
            ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), pub).verify(
                sig, ctx + b"\x00" + msg, ec.ECDSA(hashes.SHA256()))
        else:
            _MLDSA[alg][1].from_public_bytes(pub).verify(sig, msg, context=ctx)
        return True
    except (InvalidSignature, ValueError):
        return False


# ---------------------------------------------------------------------------
# Public interface: Signer + verify(), single or composite
# ---------------------------------------------------------------------------
@dataclass
class Signer:
    alg: str
    _keys: list  # one private key per component, same order as components()

    @classmethod
    def generate(cls, alg: str) -> "Signer":
        return cls(alg, [_gen(a) for a in components(alg)])

    @property
    def public(self) -> bytes:
        return b"".join(_pub_raw(a, k) for a, k in zip(components(self.alg), self._keys))

    def sign(self, msg: bytes, ctx: bytes) -> bytes:
        comps = components(self.alg)
        if len(comps) == 1:
            return _sign(self.alg, self._keys[0], msg, ctx)
        m = _composite_msg(self.alg, ctx, msg)
        # Ed25519 signature is fixed 64 bytes, so the split is unambiguous.
        return b"".join(_sign(a, k, m, b"") for a, k in zip(comps, self._keys))

    def component(self, alg: str):
        """Expose one component key (used by the Q-day simulation only)."""
        return self._keys[components(self.alg).index(alg)]

    def export(self) -> dict:
        """Secret key material (Ed25519 raw key, ML-DSA 32-byte seed) for key files."""
        if "ES256" in components(self.alg):
            raise ValueError("ES256 export not supported")
        return {"alg": self.alg, "keys": [k.private_bytes_raw().hex() for k in self._keys]}

    @classmethod
    def load(cls, d: dict) -> "Signer":
        keys = []
        for a, h in zip(components(d["alg"]), d["keys"]):
            raw = bytes.fromhex(h)
            if a in SLH:
                import slh
                keys.append(slh.PrivateKey(a, raw))
            else:
                keys.append(ed25519.Ed25519PrivateKey.from_private_bytes(raw) if a == "Ed25519"
                            else _MLDSA[a][0].from_seed_bytes(raw))
        return cls(d["alg"], keys)


def components(alg: str) -> list[str]:
    return alg.split("+")


def _split(alg: str, pub: bytes, sig: bytes):
    """Composite = Ed25519 (32 B pub / 64 B sig) followed by ML-DSA."""
    a, b = components(alg)
    assert a == "Ed25519"
    return [(a, pub[:32], sig[:64]), (b, pub[32:], sig[64:])]


def verify(alg: str, pub: bytes, msg: bytes, sig: bytes, ctx: bytes) -> bool:
    comps = components(alg)
    if len(comps) == 1:
        return _verify(alg, pub, msg, sig, ctx)
    if len(pub) <= 32 or len(sig) <= 64:
        return False
    m = _composite_msg(alg, ctx, msg)
    return all(_verify(a, p, m, s, b"") for a, p, s in _split(alg, pub, sig))


def forge_component(alg: str, classical_priv, pub: bytes, msg: bytes, ctx: bytes,
                    pq_sig_guess: bytes | None = None) -> bytes:
    """Q-day adversary for a composite: holds the CLASSICAL private key (what a
    CRQC would recover from the public key) but not the ML-DSA key. Produces a
    valid Ed25519 component and a junk/borrowed ML-DSA component."""
    m = _composite_msg(alg, ctx, msg)
    ed = classical_priv.sign(m)
    pq_len = _MLDSA[components(alg)[1]][3]
    return ed + (pq_sig_guess if pq_sig_guess is not None else bytes(pq_len))


def sizes(alg: str) -> dict:
    s = Signer.generate(alg)
    return {"pub_bytes": len(s.public), "sig_bytes": len(s.sign(b"x", b"size"))}
