"""Generate keys and the shared public config for the distributed PQ log.

Writes into --out (keep it out of the repo; secret files are mode 600):
  public.json            origin, log and witness URLs and public keys, quorum,
                         admission policy, and the real design hash / assessment
                         used for synthetic job statements
  log_key.json           log operator's ML-DSA-44 key
  witness_<name>.json    one ML-DSA-44 key per witness
  client_keys.json       registrar, certifier, device, operator, customers (hybrid)
With --tls (https:// URLs), also a private CA and one TLS certificate per server:
  tls_ca.pem             CA certificate every client verifies against (named in public.json)
  tls_log.pem/.key       the log's certificate and key
  tls_<name>.pem/.key    one per witness
The CA's private key is not written: it signs the server certificates here and is discarded.

Run:  python3 poc/net_keygen.py --out DIR --log http://D2:18700 \
          --witness w-D1=http://D1:18701 --witness w-D3=http://D3:18701 --witness w-D4=http://D4:18701
"""
from __future__ import annotations

import argparse
import datetime
import ipaddress
import json
import os
from pathlib import Path
from urllib.parse import urlparse

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

import sigs
from common import REAL_BUNDLES, load_bundle


def write(path: Path, obj: dict, secret: bool):
    path.write_text(json.dumps(obj, indent=1))
    if secret:
        os.chmod(path, 0o600)


def tls_files(out: Path, servers: dict[str, str]):
    """A throwaway CA (ECDSA P-256) and a server certificate for each name -> URL, valid for 30 days."""
    now = datetime.datetime.now(datetime.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "pqcm lab test CA")])
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key())
          .serial_number(x509.random_serial_number()).not_valid_before(now)
          .not_valid_after(now + datetime.timedelta(days=30))
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .sign(ca_key, hashes.SHA256()))
    (out / "tls_ca.pem").write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    for name, url in servers.items():
        host = urlparse(url).hostname
        try:
            san = x509.IPAddress(ipaddress.ip_address(host))
        except ValueError:
            san = x509.DNSName(host)
        key = ec.generate_private_key(ec.SECP256R1())
        cert = (x509.CertificateBuilder()
                .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
                .issuer_name(ca_name).public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=30))
                .add_extension(x509.SubjectAlternativeName([san]), critical=False)
                .sign(ca_key, hashes.SHA256()))
        (out / f"tls_{name}.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        kp = out / f"tls_{name}.key"
        kp.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                         serialization.NoEncryption()))
        os.chmod(kp, 0o600)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--log", required=True)
    ap.add_argument("--witness", action="append", required=True, help="name=url")
    ap.add_argument("--quorum", type=int, default=2)
    ap.add_argument("--tls", action="store_true", help="make a private CA and server certificates (https URLs)")
    a = ap.parse_args()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    g = sigs.Signer.generate
    log_key = g("ML-DSA-44")
    wit = [(n, u, g("ML-DSA-44")) for n, u in (x.split("=", 1) for x in a.witness)]
    client = {"registrar": g("Ed25519+ML-DSA-65"), "certifier": g("Ed25519+ML-DSA-65"),
              "device": g("Ed25519+ML-DSA-65"), "operator": g("Ed25519+ML-DSA-65"),
              "customers": [g("Ed25519+ML-DSA-65") for _ in range(3)]}
    p = load_bundle(REAL_BUNDLES[0])["payload"]
    public = {
        "origin": "pqcm.lab/net-log",
        "log": {"url": a.log, "alg": log_key.alg, "pub": log_key.public.hex()},
        "witnesses": [{"name": n, "url": u, "alg": k.alg, "pub": k.public.hex()} for n, u, k in wit],
        "quorum": a.quorum,
        "policy": {"registrars": [client["registrar"].public.hex()],
                   "certifiers": [client["certifier"].public.hex()], "archivists": []},
        "design_sha256": p["design"]["gcode_sha256"],
        "assessment": {k: p["assessment"][k] for k in ("quality", "delivery", "compliance", "rating_value")},
        "window": p["window"],
        "source_bundle": REAL_BUNDLES[0],
    }
    if a.tls:
        servers = {"log": a.log, **{n: u for n, u, _ in wit}}
        assert all(u.startswith("https://") for u in servers.values()), "--tls needs https:// URLs"
        tls_files(out, servers)
        public["tls_ca"] = "tls_ca.pem"
    write(out / "public.json", public, False)
    write(out / "log_key.json", {"key": log_key.export()}, True)
    for n, _, k in wit:
        write(out / f"witness_{n}.json", {"name": n, "key": k.export()}, True)
    write(out / "client_keys.json",
          {k: ([s.export() for s in v] if isinstance(v, list) else v.export()) for k, v in client.items()}, True)
    print(f"wrote config and keys for 1 log + {len(wit)} witnesses to {out}")


if __name__ == "__main__":
    main()
