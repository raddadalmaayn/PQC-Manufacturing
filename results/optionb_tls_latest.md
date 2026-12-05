# Option B: TLS key exchange on the four-org testbed (2026-12-03T13:57:13-0700)

Method: tcpdump on D1 (port 7051; LAN capture filtered to D2, loopback capture for the SDK), ~10 s each, while running read-only triggers; ClientHello/ServerHello parsed by poc/tls_groups.py; raw captures deleted after parsing.

| Connection | Client offers (first) | Server selects | PQ? |
|---|---|---|---|
| Fabric CLI (peer v3.1.4, Go 1.26) -> peer0.org2, cross-machine (3 connections) | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, ... | **X25519MLKEM768** | yes (hybrid) |
| control: openssl s_client (OpenSSL 3.0.13) -> peer0.org2 (1 connection) | x25519, secp256r1, x448, ... | **x25519** | no |
| Go TLS client on D1 host with the Fabric CLI fingerprint (likely the lab-show sampler; not verified) -> peer0.org1 (8 connections) | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, ... | **X25519MLKEM768** | yes (hybrid) |
| Node SDK q.js (Node 18.20.8, OpenSSL 3.0.16) -> peer0.org1 via localhost (1 connection) | x25519, secp256r1, x448, ... | **x25519** | no |

**Findings**

- Fabric 3.1.4 (Go 1.26) offers and selects X25519MLKEM768 for its own TLS connections. Fabric does not pin key-exchange groups, so it inherits Go's default (hybrid since Go 1.24). Peer-to-peer gossip, which carries private-data dissemination, uses the same Fabric TLS client and the same server port; it was **not captured directly** (its connections are long-lived and no new one opened during the window), so for gossip this is a strong inference, not an observation.
- The Node SDK hop, where private data enters as transient data, negotiates **classical x25519**: Node 18's OpenSSL 3.0 cannot offer ML-KEM. Traffic on this hop recorded today is exposed to harvest-now-decrypt-later.
- Control: the parser's reading of the openssl connection (x25519) matches OpenSSL's own report ("Server Temp Key: X25519").
- The single-host testbed image (Fabric 3.1.0, Go 1.24.0) should behave the same; not measured.
- Certificates stay ECDSA (cryptogen): hybrid key exchange protects confidentiality of recorded traffic, not authentication after Q-day.
- Not covered by TLS: private data at rest in each authorized peer's private store. HPKE-sealed payloads stay protected end to end and at rest.

**Remedy to test:** a client runtime whose TLS offers ML-KEM (e.g. the Fabric Gateway Go client, or Node with OpenSSL >= 3.5), then repeat this capture.
