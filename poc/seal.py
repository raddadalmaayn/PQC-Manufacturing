"""Post-quantum confidentiality for evidence bundles and design files.

HPKE (RFC 9180) single-shot base mode, from pyca/cryptography, with the
hybrid KEMs it ships:
  hybrid-768  : ML-KEM-768 + X25519,  HKDF-SHA256, AES-256-GCM  (web default)
  cnsa-1024   : ML-KEM-1024 + P-384,  HKDF-SHA384, AES-256-GCM  (CNSA 2.0 level)
  pq-1024     : ML-KEM-1024 alone,    HKDF-SHA384, AES-256-GCM
  x25519      : classical baseline,   HKDF-SHA256, AES-256-GCM  (NOT quantum-safe)

`info` binds the ciphertext to its context (asset ID + purpose): a bundle
sealed for PART-CUBE-001 will not open as anything else. The ledger / log
keeps the SHA-256 of the plaintext, so sealing does not change the existing
offChainDataHash commitment.

Why it matters for manufacturing: a design file (G-code, STL, build
parameters) or a telemetry trace captured in transit today can be stored and
decrypted once a quantum computer exists ("harvest now, decrypt later");
aerospace and defence parts stay in service 20-30+ years.
"""
from __future__ import annotations

from dataclasses import dataclass

from cryptography.hazmat.primitives import hpke
from cryptography.hazmat.primitives.asymmetric import ec, mlkem, x25519

SUITES = {
    "hybrid-768": (hpke.KEM.MLKEM768_X25519, hpke.KDF.HKDF_SHA256, hpke.AEAD.AES_256_GCM),
    "cnsa-1024": (hpke.KEM.MLKEM1024_P384, hpke.KDF.HKDF_SHA384, hpke.AEAD.AES_256_GCM),
    "pq-1024": (hpke.KEM.MLKEM1024, hpke.KDF.HKDF_SHA384, hpke.AEAD.AES_256_GCM),
    "x25519": (hpke.KEM.X25519, hpke.KDF.HKDF_SHA256, hpke.AEAD.AES_256_GCM),
}
QUANTUM_SAFE = {"hybrid-768": True, "cnsa-1024": True, "pq-1024": True, "x25519": False}


def _gen(suite: str):
    if suite == "hybrid-768":
        return hpke.MLKEM768X25519PrivateKey(mlkem.MLKEM768PrivateKey.generate(),
                                             x25519.X25519PrivateKey.generate())
    if suite == "cnsa-1024":
        return hpke.MLKEM1024P384PrivateKey(mlkem.MLKEM1024PrivateKey.generate(),
                                            ec.generate_private_key(ec.SECP384R1()))
    if suite == "pq-1024":
        return mlkem.MLKEM1024PrivateKey.generate()
    return x25519.X25519PrivateKey.generate()


@dataclass
class Recipient:
    """An auditor, customer, regulator, or a printer that may receive a design."""
    name: str
    suite: str
    _priv: object

    @classmethod
    def generate(cls, name: str, suite: str = "hybrid-768") -> "Recipient":
        return cls(name, suite, _gen(suite))

    @property
    def public(self):
        return self._priv.public_key()

    def open(self, ciphertext: bytes, info: bytes) -> bytes:
        return _suite(self.suite).decrypt(ciphertext, self._priv, info=info)


def _suite(name: str) -> hpke.Suite:
    return hpke.Suite(*SUITES[name])


def seal(plaintext: bytes, recipient_public, suite: str, info: bytes) -> bytes:
    return _suite(suite).encrypt(plaintext, recipient_public, info=info)


def overhead(suite: str) -> int:
    """Ciphertext bytes added to the plaintext: KEM encapsulation + AEAD tag."""
    return SUITES[suite][0].enc_length() + 16
