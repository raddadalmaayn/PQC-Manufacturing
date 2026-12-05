"""Read single members of a remote zip over HTTP range requests.

NIST's melt-pool camera archive is one 33 GB zip. zipfile only needs a seekable
file object, so this one fetches byte ranges on demand (with a small block
cache) and lets us list the archive or extract chosen layers without
downloading the rest.

  python3 poc/rangezip.py list URL
  python3 poc/rangezip.py get URL MEMBER OUTDIR
"""
from __future__ import annotations

import io
import shutil
import sys
import urllib.request
import zipfile
from pathlib import Path

BLOCK = 1 << 20


class HTTPRangeFile(io.RawIOBase):
    def __init__(self, url: str):
        self.url, self.pos, self.cache = url, 0, {}
        req = urllib.request.Request(url, method="HEAD")
        with urllib.request.urlopen(req, timeout=60) as r:
            self.size = int(r.headers["Content-Length"])
        self.requests = 0

    def seekable(self):
        return True

    def readable(self):
        return True

    def tell(self):
        return self.pos

    def seek(self, off, whence=io.SEEK_SET):
        self.pos = {io.SEEK_SET: off, io.SEEK_CUR: self.pos + off, io.SEEK_END: self.size + off}[whence]
        return self.pos

    def _block(self, i: int) -> bytes:
        if i not in self.cache:
            lo, hi = i * BLOCK, min(self.size, (i + 1) * BLOCK) - 1
            req = urllib.request.Request(self.url, headers={"Range": f"bytes={lo}-{hi}"})
            with urllib.request.urlopen(req, timeout=120) as r:
                if r.status != 206:
                    raise IOError(f"server ignored the range request (HTTP {r.status})")
                self.cache[i] = r.read()
            self.requests += 1
            if len(self.cache) > 64:
                self.cache.pop(next(iter(self.cache)))
        return self.cache[i]

    def read(self, n=-1):
        if n is None or n < 0:
            n = self.size - self.pos
        out = bytearray()
        while n > 0 and self.pos < self.size:
            b = self._block(self.pos // BLOCK)
            off = self.pos % BLOCK
            chunk = b[off:off + n]
            out += chunk
            self.pos += len(chunk)
            n -= len(chunk)
        return bytes(out)

    def readinto(self, b):
        data = self.read(len(b))
        b[:len(data)] = data
        return len(data)


def main():
    cmd, url = sys.argv[1], sys.argv[2]
    f = HTTPRangeFile(url)
    z = zipfile.ZipFile(io.BufferedReader(f, buffer_size=BLOCK))
    if cmd == "list":
        infos = z.infolist()
        for i in infos[:8] + ([None] if len(infos) > 16 else []) + infos[-8:]:
            print("   ..." if i is None else f"{i.file_size / 1e6:10.1f} MB  {i.filename}")
        print(f"{len(infos)} members, {sum(i.file_size for i in infos) / 1e9:.1f} GB uncompressed; "
              f"{f.requests} range requests")
    elif cmd == "get":
        member, outdir = sys.argv[3], Path(sys.argv[4])
        outdir.mkdir(parents=True, exist_ok=True)
        with z.open(member) as src, open(outdir / Path(member).name, "wb") as dst:
            shutil.copyfileobj(src, dst, BLOCK)
        print(f"extracted {member} ({z.getinfo(member).file_size / 1e6:.1f} MB) with {f.requests} range requests")


if __name__ == "__main__":
    main()
