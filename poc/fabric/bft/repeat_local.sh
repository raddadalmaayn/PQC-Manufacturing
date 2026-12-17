#!/usr/bin/env bash
# Repeat the laptop BFT censorship run R times, each on a freshly wiped network (same channel material from
# make_bft.sh local), phases L1-L4 as in the single run. Writes results/bft_local_repeat_<date>/rep_NN/.
#
#   poc/fabric/bft/repeat_local.sh BIN_DIR R
#
# BIN_DIR holds orderer-pqcm-bft, osnadmin and pqcm-censorprobe. Summarize with poc/bft_report.py --repeat DIR.
set -euo pipefail
BIN=${1:?usage: repeat_local.sh BIN_DIR R}
R=${2:?usage: repeat_local.sh BIN_DIR R}
ROOT=$(cd "$(dirname "$0")/../../.." && pwd)
D=$ROOT/data/bft-local
ORG=$D/crypto/ordererOrganizations/orderer.pqcm-test.local
OUT=$ROOT/results/bft_local_repeat_$(date +%Y%m%d)
P=(-ca "$ORG/tlsca/tlsca.orderer.pqcm-test.local-cert.pem"
   -msp "$D/crypto/peerOrganizations/client.pqcm-test.local/users/User1@client.pqcm-test.local/msp"
   -mspid PQCMTestClientMSP -channel bftchan -every 4 -gap 100ms -n 40)
ALL=127.0.0.1:7061,127.0.0.1:7062,127.0.0.1:7063,127.0.0.1:7064
for r in $(seq -w 1 "$R"); do
  rep=$OUT/rep_$r
  mkdir -p "$rep"
  "$(dirname "$0")/run_local.sh" "$BIN" stop >/dev/null
  rm -rf "$D/run"
  "$(dirname "$0")/run_local.sh" "$BIN" start >/dev/null
  sleep 5
  "$BIN/pqcm-censorprobe" -broadcast 127.0.0.1:7061 -deliver 127.0.0.1:7062 "${P[@]}" -wait 100s \
    -phase L1-leader-only -out "$rep/L1.json" 2>/dev/null
  "$BIN/pqcm-censorprobe" -broadcast $ALL -deliver 127.0.0.1:7062 "${P[@]}" -wait 150s \
    -phase L2-all-orderers -out "$rep/L2.json" 2>/dev/null
  "$BIN/pqcm-censorprobe" -broadcast $ALL -deliver 127.0.0.1:7062 "${P[@]}" -wait 40s \
    -phase L3-dishonest-follower -out "$rep/L3.json" 2>/dev/null
  "$BIN/pqcm-censorprobe" -broadcast 127.0.0.1:7061 -deliver 127.0.0.1:7062 "${P[@]}" -wait 40s \
    -phase L4-follower-only -out "$rep/L4.json" 2>/dev/null
  "$(dirname "$0")/run_local.sh" "$BIN" stop >/dev/null
  (cd "$ROOT/poc" && python3 bft_report.py --leaders "$D/run" "$rep" >/dev/null)
  echo "rep $r done $(date +%T)"
done
"$(dirname "$0")/run_local.sh" "$BIN" stop >/dev/null
