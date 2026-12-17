#!/usr/bin/env bash
# Laptop dry run of the BFT censorship experiment (see ../PLAN_BFT.md): four orderers on 127.0.0.1 built with
# the marker hook, the hook enabled only on bft1 (the leader of view 0), channel bftchan from make_bft.sh local.
#
#   run_local.sh BIN_DIR start     start the four orderers and join them to bftchan
#   run_local.sh BIN_DIR stop      stop them (data stays in data/bft-local/run for inspection)
#
# BIN_DIR holds orderer-pqcm-bft and osnadmin built from the patched Fabric v3.1.4 tree.
set -euo pipefail
BIN=${1:?usage: run_local.sh BIN_DIR start|stop}
ROOT=$(cd "$(dirname "$0")/../../.." && pwd)
D=$ROOT/data/bft-local
RUN=$D/run
ORG=$D/crypto/ordererOrganizations/orderer.pqcm-test.local
MARKER=${PQCM_MARKER:-PQCM-CENSOR-ME}
CENSOR_NODES=${PQCM_CENSOR_NODES:-1}

case ${2:?start|stop} in
stop)
  for i in 1 2 3 4; do [ -f "$RUN/node$i.pid" ] && kill "$(cat "$RUN/node$i.pid")" 2>/dev/null || true; done
  rm -f "$RUN"/node*.pid; echo stopped; exit 0 ;;
start) ;;
*) echo "start|stop"; exit 1 ;;
esac

mkdir -p "$RUN"
for i in 1 2 3 4; do
  N=$ORG/orderers/bft$i.orderer.pqcm-test.local
  marker=""
  [[ " $CENSOR_NODES " == *" $i "* ]] && marker=$MARKER
  env -i PATH="$PATH" HOME="$HOME" FABRIC_CFG_PATH="$HOME/fabric-v3.1.4/sampleconfig" \
    ORDERER_GENERAL_LISTENADDRESS=127.0.0.1 ORDERER_GENERAL_LISTENPORT=706$i \
    ORDERER_GENERAL_LOCALMSPID=PQCMTestOrdererMSP ORDERER_GENERAL_LOCALMSPDIR="$N/msp" \
    ORDERER_GENERAL_TLS_ENABLED=true ORDERER_GENERAL_TLS_PRIVATEKEY="$N/tls/server.key" \
    ORDERER_GENERAL_TLS_CERTIFICATE="$N/tls/server.crt" ORDERER_GENERAL_TLS_ROOTCAS="[$N/tls/ca.crt]" \
    ORDERER_GENERAL_CLUSTER_CLIENTCERTIFICATE="$N/tls/server.crt" \
    ORDERER_GENERAL_CLUSTER_CLIENTPRIVATEKEY="$N/tls/server.key" \
    ORDERER_GENERAL_CLUSTER_ROOTCAS="[$N/tls/ca.crt]" \
    ORDERER_GENERAL_BOOTSTRAPMETHOD=none ORDERER_CHANNELPARTICIPATION_ENABLED=true \
    ORDERER_ADMIN_LISTENADDRESS=127.0.0.1:707$i ORDERER_ADMIN_TLS_ENABLED=true \
    ORDERER_ADMIN_TLS_CERTIFICATE="$N/tls/server.crt" ORDERER_ADMIN_TLS_PRIVATEKEY="$N/tls/server.key" \
    ORDERER_ADMIN_TLS_ROOTCAS="[$N/tls/ca.crt]" ORDERER_ADMIN_TLS_CLIENTAUTHREQUIRED=true \
    ORDERER_ADMIN_TLS_CLIENTROOTCAS="[$N/tls/ca.crt]" \
    ORDERER_OPERATIONS_LISTENADDRESS=127.0.0.1:946$i ORDERER_METRICS_PROVIDER=disabled \
    ORDERER_FILELEDGER_LOCATION="$RUN/node$i/ledger" \
    ORDERER_CONSENSUS_WALDIR="$RUN/node$i/wal" ORDERER_CONSENSUS_SNAPDIR="$RUN/node$i/snap" \
    FABRIC_LOGGING_SPEC="info:orderer.consensus.smartbft=debug" \
    PQCM_CENSOR_MARKER="$marker" \
    "$BIN/orderer-pqcm-bft" > "$RUN/node$i.log" 2>&1 &
  echo $! > "$RUN/node$i.pid"
  echo "bft$i pid $! hook: ${marker:-off}"
done
sleep 3
A=$ORG/users/Admin@orderer.pqcm-test.local/tls
for i in 1 2 3 4; do
  "$BIN/osnadmin" channel join --channelID bftchan --config-block "$D/bftchan.block" -o 127.0.0.1:707$i \
    --ca-file "$A/ca.crt" --client-cert "$A/client.crt" --client-key "$A/client.key" | head -c 300; echo
done
