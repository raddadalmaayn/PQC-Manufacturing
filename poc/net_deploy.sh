#!/usr/bin/env bash
# Deploy / start / stop the distributed PQ log on the four-org LAN testbed.
# Log on D2 (supplier org), witnesses on D1, D3, D4, benchmark client on D1.
# Everything runs as the lab user (PQCM_USER) under ~/pqc-log (no root, no systemd). The
# cryptography package is copied from this machine's .venv (same Python 3.12,
# x86_64, glibc >= 2.28), so nothing is downloaded on the lab machines.
#
#   poc/net_deploy.sh keygen CONFIG_DIR [tls]  generate keys + public.json (keep CONFIG_DIR out of the repo);
#                                           'tls' adds a private CA and server certificates (HTTPS everywhere)
#   poc/net_deploy.sh push   CONFIG_DIR     copy code, libs, config and each host's own key file
#   poc/net_deploy.sh start  BATCH_MS       start witnesses, then the log (HTTPS if the config was made with tls)
#   poc/net_deploy.sh stop                  stop all services
#   poc/net_deploy.sh bench  ARGS...        run net_bench.py on D1 (results stay in ~/pqc-log on D1)
set -euo pipefail
cd "$(dirname "$0")"
# Addresses, user and SSH key come from poc/lab.env (git-ignored; see lab.env.example) or the environment.
[ -f lab.env ] && { set -a; . ./lab.env; set +a; }
: "${PQCM_D1:?set PQCM_D1..PQCM_D4 and PQCM_USER in poc/lab.env (see lab.env.example)}"
KEY=${PQCM_SSH_KEY:-~/.ssh/id_ed25519}; KEY=${KEY/#\~/$HOME}; U=${PQCM_USER:?}
D1=$PQCM_D1; D2=$PQCM_D2; D3=$PQCM_D3; D4=$PQCM_D4
LOGPORT=18700; WPORT=18701
declare -A WITNESS=([$D1]=w-D1-manufacturer [$D3]=w-D3-logistics [$D4]=w-D4-regulator)
SSH="ssh -i $KEY -o ConnectTimeout=6 -o BatchMode=yes"
SCP="scp -q -i $KEY -o BatchMode=yes"
SITE=$(cd .. && pwd)/.venv/lib/python3.12/site-packages

case "${1:-}" in
keygen)
  S=http; TLS=""; [ "${3:-}" = tls ] && S=https && TLS=--tls
  ../.venv/bin/python net_keygen.py --out "$2" --log "$S://$D2:$LOGPORT" \
    --witness "w-D1-manufacturer=$S://$D1:$WPORT" --witness "w-D3-logistics=$S://$D3:$WPORT" \
    --witness "w-D4-regulator=$S://$D4:$WPORT" $TLS ;;
push)
  CFG=$2
  for h in $D1 $D2 $D3 $D4; do
    $SSH $U@$h 'mkdir -p ~/pqc-log/lib && chmod 700 ~/pqc-log && rm -f ~/pqc-log/tls_*'   # no stale certificates
    $SCP common.py sigs.py merkle.py pqlog.py nettls.py net_log.py net_witness.py net_bench.py "$CFG/public.json" $U@$h:pqc-log/
    [ -f "$CFG/tls_ca.pem" ] && $SCP "$CFG/tls_ca.pem" $U@$h:pqc-log/
    $SCP -r "$SITE"/cryptography "$SITE"/cryptography-*.dist-info "$SITE"/cffi "$SITE"/_cffi_backend*.so \
         "$SITE"/pycparser $U@$h:pqc-log/lib/
  done
  $SCP "$CFG/log_key.json" $U@$D2:pqc-log/
  for h in "${!WITNESS[@]}"; do $SCP "$CFG/witness_${WITNESS[$h]}.json" $U@$h:pqc-log/; done
  if [ -f "$CFG/tls_ca.pem" ]; then
    $SCP "$CFG/tls_log.pem" "$CFG/tls_log.key" $U@$D2:pqc-log/
    for h in "${!WITNESS[@]}"; do $SCP "$CFG/tls_${WITNESS[$h]}.pem" "$CFG/tls_${WITNESS[$h]}.key" $U@$h:pqc-log/; done
  fi
  $SCP "$CFG/client_keys.json" $U@$D1:pqc-log/
  for h in $D1 $D2 $D3 $D4; do $SSH $U@$h 'chmod 600 ~/pqc-log/*key*.json ~/pqc-log/witness_*.json ~/pqc-log/tls_*.key 2>/dev/null; true'; done
  echo "pushed to D1-D4" ;;
start)
  BATCH=${2:-50}
  for h in "${!WITNESS[@]}"; do
    # ';' not '&&' so '&' backgrounds only the service; setsid + stdin from /dev/null so it
    # does not hold the ssh session open
    W=${WITNESS[$h]}
    $SSH -n $U@$h "cd ~/pqc-log || exit 1; T=; [ -f tls_$W.pem ] && T='--tls-cert tls_$W.pem --tls-key tls_$W.key'; \
      PYTHONPATH=lib setsid nohup python3 net_witness.py --keys witness_$W.json \
      --public public.json --port $WPORT \$T > witness.log 2>&1 < /dev/null & echo \$! > witness.pid"
  done
  $SSH -n $U@$D2 "cd ~/pqc-log || exit 1; T=; [ -f tls_log.pem ] && T='--tls-cert tls_log.pem --tls-key tls_log.key'; \
    PYTHONPATH=lib setsid nohup python3 net_log.py --keys log_key.json --public public.json \
    --port $LOGPORT --batch-ms $BATCH \$T > log.log 2>&1 < /dev/null & echo \$! > log.pid"
  # liveness probes only (-k): the services and clients verify certificates themselves
  S=http; $SSH $U@$D2 'test -f ~/pqc-log/tls_log.pem' && S=https
  for i in $(seq 1 50); do curl -sk -m 1 -o /dev/null "$S://$D2:$LOGPORT/stats" && break; sleep 0.2; done
  for h in "${!WITNESS[@]}"; do curl -sk -m 2 "$S://$h:$WPORT/state" | cut -c1-60; echo; done
  curl -sk -m 2 "$S://$D2:$LOGPORT/stats"; echo ;;
stop)
  for h in $D1 $D2 $D3 $D4; do
    $SSH $U@$h 'cd ~/pqc-log 2>/dev/null || exit 0; for f in log.pid witness.pid; do [ -f $f ] && kill $(cat $f) 2>/dev/null; rm -f $f; done; true'
  done
  echo "stopped" ;;
bench)
  shift
  $SSH $U@$D1 "cd ~/pqc-log && PYTHONPATH=lib python3 net_bench.py --public public.json --client-keys client_keys.json $*" ;;
*)
  sed -n 2,14p "$0"; exit 1 ;;
esac
