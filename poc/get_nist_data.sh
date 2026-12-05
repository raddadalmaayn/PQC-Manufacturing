#!/usr/bin/env bash
# Fetch the subset of NIST AMMT "Overhang Part X4" (mds2-2233, NIST open license)
# that the RQ2 replay uses, about 1.6 GB of the 79 GB record:
#   DAQ.zip (1.2 GB, 100 kHz laser position/power, 250 layers) + metadata zips,
#   each checked against NIST's published SHA-256;
#   melt-pool camera layers 125 and 250 (~590 MB) pulled out of the 33 GB TIFF zip
#   with HTTP range requests (poc/rangezip.py; checked by the zip's CRC-32).
set -euo pipefail
cd "$(dirname "$0")/.."
D=data/nist-ammt-x4; mkdir -p "$D/mpm"
B='https://data.nist.gov/od/ds/ark:/88434/mds2-2233'
enc() { python3 -c "import urllib.parse,sys;print(urllib.parse.quote(sys.argv[1]))" "$1"; }
for f in "Build Metadata.zip" "Melt Pool Camera Metadata.zip" "Layer Camera Metadata.zip" "Part Geometry.zip" "DAQ.zip"; do
  u="$B/$(enc "$f")"
  curl -s -L --retry 3 -C - -o "$D/$f" "$u"
  want=$(curl -s -L "$u.sha256" | grep -oE '[0-9a-f]{64}' | head -1)
  got=$(sha256sum "$D/$f" | cut -d' ' -f1)
  [ "$want" = "$got" ] && echo "OK  $f" || { echo "SHA-256 MISMATCH  $f"; exit 1; }
done
U="$B/$(enc 'Melt Pool Camera TIFF Stacks.zip')"
for L in 0125 0250; do
  [ -f "$D/mpm/MPMcamera_L$L.tif" ] || .venv/bin/python poc/rangezip.py get "$U" "Melt Pool Camera TIFF Stacks/MPMcamera_L$L.tif" "$D/mpm"
done
