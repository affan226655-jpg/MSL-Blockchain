#!/usr/bin/env bash
# Disposable loopback network. Optional second argument is a local v8.1 release directory.
set -euo pipefail
umask 077
D=$(realpath -m "${1:?new directory}")
mkdir "$D"
unset MSL_TEST_PKI MSL_BACKUP_KEY MSL_REPLICAS MSL_KEEP_SECONDS MSL_LAB_REPLICA_ROOT
P=""
stop9(){ if [[ -n $P ]];then kill "$P" 2>/dev/null || true; wait "$P" || true;P="";fi; }
trap stop9 EXIT
at9(){
 for i in {1..150};do
  if curl -sSf --max-time 3 http://127.0.0.1:31003/v8/economy 2>/dev/null|jq -e ".verified and .height >= $1" >/dev/null;then return;fi
  kill -0 "$P" || exit 1
  sleep 1
 done
 echo "Height timeout" >&2;exit 1
}
address="p5$(openssl rand -base64 32|tr '+/' '-_'|tr -d '=')"
( cd "${2:-.}" && exec bash testnet/demo.sh "$D/net" "$address" ) >"$D/demo.log" 2>&1 & P=$!
at9 7
stop9
home=$D/net/v0
if [[ $# -gt 1 ]];then
 before=$(cd "$2" && ./msl current-pin "$home")
 sha256sum "$home/state6.db" >"$D/old.hash"
 ./msl migrate9 "$home"
 test "$before" = "$(./msl current-pin "$home")"
 sha256sum -c "$D/old.hash"
 echo "PASS migration preserved application hash and legacy file"
fi
export MSL_BACKUP_KEY="$D/secret" MSL_KEEP_SECONDS=0 MSL_LAB_REPLICA_ROOT="$D/replicas"
openssl rand 32 >"$MSL_BACKUP_KEY"
sed -i 's/^timeout_commit = .*/timeout_commit = "120ms"/' "$D"/net/v*/config/config.toml
bash testnet/local.sh "$D/net" >"$D/live.log" 2>&1 & P=$!
at9 200
curl -fsS http://127.0.0.1:31003/v9/storage | jq -e '.engine=="RocksDB" and .prunedThrough>=64 and .stateJsonBytes>.stateZstdBytes'
# Comet H+1 carries the root committed at H.
root=$(curl -fsS 'http://127.0.0.1:31001/commit?height=65' |jq -er '.result.signed_header.header.app_hash'|tr A-F a-f)
stop9
./msl storage9 "$home"|tee "$D/store.json"
jq -e '.prunedThrough>=64 and .oldestCheckpoint>=128' "$D/store.json"
./msl verify9 "$home" 192
root192=$(./msl verify9 "$home" 192|jq -r .selected.appHash)
MSL_REPLICAS="$D/replicas/v0" ./msl archive9 "$home" 192 "$root192" >"$D/backfill.json"
mkdir "$D/observer";cp "$home/founding.json" "$D/observer/"
./msl restore6 "$D/observer" "$D"/replicas/v0/*-64.archive "$root"
test "$(./msl storage9 "$D/observer"|jq -r .appHash)" = "$root"
echo "PASS archived state restored to a fresh database and matched block 65"
height=$(jq -r .height "$D/store.json")
bash testnet/local.sh "$D/net" >"$D/resume.log" 2>&1 & P=$!
at9 "$((height+4))"
echo "PASS restart and consensus progress after pruning"
