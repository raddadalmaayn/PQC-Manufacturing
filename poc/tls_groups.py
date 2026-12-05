"""Option B measurement: which key exchange does a TLS connection negotiate?

Reads a pcap (tcpdump -w, Ethernet or Linux "any" capture), reassembles each
TCP connection that starts inside the capture, and reports from the
cleartext TLS 1.3 handshake:
  - groups the client offers (supported_groups) and sends shares for (key_share)
  - the group the server selects (ServerHello key_share, or HelloRetryRequest)
  - TLS version and cipher suite
Only ClientHello and ServerHello are parsed; nothing encrypted is touched.
No dependencies beyond the standard library.

Run:  python3 poc/tls_groups.py capture.pcap [--json out.json]
"""
from __future__ import annotations

import json
import struct
import sys
from collections import defaultdict

GROUPS = {
    0x0017: "secp256r1", 0x0018: "secp384r1", 0x0019: "secp521r1", 0x001d: "x25519", 0x001e: "x448",
    0x0200: "MLKEM512", 0x0201: "MLKEM768", 0x0202: "MLKEM1024",
    0x0100: "ffdhe2048", 0x0101: "ffdhe3072", 0x0102: "ffdhe4096", 0x0103: "ffdhe6144", 0x0104: "ffdhe8192",
    0x11eb: "SecP256r1MLKEM768", 0x11ec: "X25519MLKEM768", 0x11ed: "SecP384r1MLKEM1024",
    0x6399: "X25519Kyber768Draft00",
}
PQ_GROUPS = {0x0200, 0x0201, 0x0202, 0x11eb, 0x11ec, 0x11ed, 0x6399}
SUITES = {0x1301: "TLS_AES_128_GCM_SHA256", 0x1302: "TLS_AES_256_GCM_SHA384",
          0x1303: "TLS_CHACHA20_POLY1305_SHA256"}
HRR_RANDOM = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")


def gname(g: int) -> str:
    return GROUPS.get(g, f"0x{g:04x}")


def read_pcap(path: str):
    data = open(path, "rb").read()
    magic = data[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        end = "<"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        end = ">"
    else:
        raise ValueError("not a classic pcap file (pcapng is not supported; use tcpdump -w)")
    linktype = struct.unpack(end + "I", data[20:24])[0]
    off = 24
    while off + 16 <= len(data):
        ts, tsu, incl, _ = struct.unpack(end + "IIII", data[off:off + 16])
        yield linktype, ts + tsu / 1e6, data[off + 16:off + 16 + incl]
        off += 16 + incl


def ip_payload(linktype: int, frame: bytes):
    if linktype == 1:                     # Ethernet
        etype, l2 = struct.unpack(">H", frame[12:14])[0], 14
    elif linktype == 113:                 # Linux SLL
        etype, l2 = struct.unpack(">H", frame[14:16])[0], 16
    elif linktype == 276:                 # Linux SLL2
        etype, l2 = struct.unpack(">H", frame[0:2])[0], 20
    else:
        return None
    if etype != 0x0800:
        return None
    return frame[l2:]


def tcp_segments(path: str):
    for lt, ts, frame in read_pcap(path):
        ip = ip_payload(lt, frame)
        if not ip or ip[9] != 6:
            continue
        ihl = (ip[0] & 0x0F) * 4
        total = struct.unpack(">H", ip[2:4])[0]
        src, dst = ".".join(map(str, ip[12:16])), ".".join(map(str, ip[16:20]))
        tcp = ip[ihl:total]
        sport, dport, seq = struct.unpack(">HHI", tcp[:8])
        doff, flags = (tcp[12] >> 4) * 4, tcp[13]
        yield ts, (src, sport, dst, dport), seq, flags, tcp[doff:]


def reassemble(path: str, limit: int = 65536):
    """Byte streams per direction, for connections whose SYN is in the capture."""
    isn, segs, first_ts = {}, defaultdict(dict), {}
    for ts, flow, seq, flags, payload in tcp_segments(path):
        if flags & 0x02:                  # SYN or SYN-ACK
            isn[flow] = seq
            first_ts.setdefault(flow, ts)
        if payload:
            segs[flow].setdefault(seq, payload)
    streams = {}
    for flow, s in segs.items():
        if flow not in isn:
            continue
        nxt, buf = (isn[flow] + 1) & 0xFFFFFFFF, bytearray()
        while nxt in s and len(buf) < limit:
            p = s[nxt]
            buf += p
            nxt = (nxt + len(p)) & 0xFFFFFFFF
        streams[flow] = (first_ts[flow], bytes(buf))
    return streams


def handshake_messages(stream: bytes):
    """Concatenate TLS handshake-record payloads until the first non-handshake record."""
    hs, i = bytearray(), 0
    while i + 5 <= len(stream):
        ctype, ln = stream[i], struct.unpack(">H", stream[i + 3:i + 5])[0]
        if ctype != 0x16:
            break
        hs += stream[i + 5:i + 5 + ln]
        i += 5 + ln
    j = 0
    while j + 4 <= len(hs):
        mtype, mlen = hs[j], int.from_bytes(hs[j + 1:j + 4], "big")
        yield mtype, bytes(hs[j + 4:j + 4 + mlen])
        j += 4 + mlen


def extensions(body: bytes, at: int):
    total = struct.unpack(">H", body[at:at + 2])[0]
    k, end = at + 2, at + 2 + total
    while k + 4 <= min(end, len(body)):
        et, el = struct.unpack(">HH", body[k:k + 4])
        yield et, body[k + 4:k + 4 + el]
        k += 4 + el


def parse_client_hello(b: bytes) -> dict:
    k = 2 + 32
    k += 1 + b[k]                                     # session id
    k += 2 + struct.unpack(">H", b[k:k + 2])[0]       # cipher suites
    k += 1 + b[k]                                     # compression
    out = {"offered": [], "key_shares": [], "versions": []}
    for et, ed in extensions(b, k):
        if et == 0x000a:
            n = struct.unpack(">H", ed[:2])[0]
            out["offered"] = [gname(struct.unpack(">H", ed[2 + i:4 + i])[0]) for i in range(0, n, 2)]
        elif et == 0x0033:
            p, end = 2, 2 + struct.unpack(">H", ed[:2])[0]
            while p + 4 <= end:
                g, kl = struct.unpack(">HH", ed[p:p + 4])
                out["key_shares"].append(f"{gname(g)} ({kl} B)")
                p += 4 + kl
        elif et == 0x002b:
            out["versions"] = [f"0x{struct.unpack('>H', ed[1 + i:3 + i])[0]:04x}" for i in range(0, ed[0], 2)]
    return out


def parse_server_hello(b: bytes) -> dict:
    hrr = b[2:34] == HRR_RANDOM
    k = 2 + 32
    k += 1 + b[k]
    suite = struct.unpack(">H", b[k:k + 2])[0]
    k += 3
    out = {"hello_retry_request": hrr, "cipher_suite": SUITES.get(suite, f"0x{suite:04x}"),
           "selected_group": None, "version": "0x0303"}
    for et, ed in extensions(b, k):
        if et == 0x0033:
            g = struct.unpack(">H", ed[:2])[0]
            out["selected_group"] = gname(g)
            out["selected_is_pq_hybrid_or_pq"] = g in PQ_GROUPS
            if not hrr and len(ed) >= 4:
                out["server_share_bytes"] = struct.unpack(">H", ed[2:4])[0]
        elif et == 0x002b:
            out["version"] = f"0x{struct.unpack('>H', ed[:2])[0]:04x}"
    return out


def analyse(path: str) -> list[dict]:
    streams = reassemble(path)
    conns = []
    for (src, sport, dst, dport), (ts, data) in streams.items():
        for mtype, body in handshake_messages(data):
            if mtype == 1:
                rev = streams.get((dst, dport, src, sport))
                c = {"time": ts, "client": f"{src}:{sport}", "server": f"{dst}:{dport}", **parse_client_hello(body)}
                if rev:
                    for mt, sb in handshake_messages(rev[1]):
                        if mt == 2:
                            c.update(parse_server_hello(sb))
                            break
                conns.append(c)
            break
    return sorted(conns, key=lambda c: c["time"])


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    conns = analyse(sys.argv[1])
    for c in conns:
        print(f"{c['client']} -> {c['server']}  version {c.get('version')}  suite {c.get('cipher_suite')}")
        print(f"   client offers : {', '.join(c['offered'])}")
        print(f"   client shares : {', '.join(c['key_shares'])}")
        print(f"   server selects: {c.get('selected_group')}"
              + ("  (HelloRetryRequest)" if c.get("hello_retry_request") else ""))
    if not conns:
        print("no TLS handshakes from connections that started inside the capture")
    if "--json" in sys.argv:
        json.dump(conns, open(sys.argv[sys.argv.index("--json") + 1], "w"), indent=1)
    return 0


if __name__ == "__main__":
    sys.exit(main())
