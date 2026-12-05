"""Optional TLS for the distributed PQ log (RQ1): the log and the witnesses serve HTTPS, and every
client verifies their certificates against a private CA made by net_keygen.py --tls.

Python 3.12 uses the system OpenSSL. On the testbed (3.0.13) TLS 1.3 therefore negotiates classical
x25519: ML-KEM groups need OpenSSL >= 3.5. Connections are kept alive, so the key exchange is paid
once per connection and each operation pays only record protection. The negotiated group is not
visible from Python 3.12; capture the handshake and parse it with tls_groups.py to report it.
"""
from __future__ import annotations

import http.client
import ssl
from pathlib import Path
from urllib.parse import urlparse


def serve_tls(httpd, cert: str, key: str):
    """Wrap a listening HTTP server so every accepted connection speaks TLS 1.3."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(cert, key)
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    return httpd


def ca_path(public: dict, public_file: str) -> str | None:
    """The CA file named in public.json, resolved next to it (None when the deployment is plain HTTP)."""
    return str(Path(public_file).resolve().parent / public["tls_ca"]) if public.get("tls_ca") else None


def connect(url: str, timeout: float, ca: str | None) -> http.client.HTTPConnection:
    u = urlparse(url)
    if u.scheme == "https":
        if not ca:
            raise ValueError(f"{url} needs a CA file (tls_ca in public.json)")
        ctx = ssl.create_default_context(cafile=ca)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        return http.client.HTTPSConnection(u.hostname, u.port, timeout=timeout, context=ctx)
    return http.client.HTTPConnection(u.hostname, u.port, timeout=timeout)


def describe(conn) -> dict:
    s = getattr(conn, "sock", None)
    if isinstance(s, ssl.SSLSocket):
        return {"tls": s.version(), "cipher": s.cipher()[0], "openssl": ssl.OPENSSL_VERSION}
    return {"tls": None, "openssl": ssl.OPENSSL_VERSION}
