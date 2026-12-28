#!/usr/bin/env bash
# One pre-enrolled Comet host. Run from the extracted package root.
set -euo pipefail
umask 077
h=${1:?private home}
network=${2:?trusted network hash}
bind=${3:?private IPv4}
port=${4:?base port}
peers=${5:?ID@private-IP:port list}
[[ $network =~ ^[0-9a-f]{64}$ && $(./msl network-id "$h") == "$network" ]]
[[ $port =~ ^[1-5][0-9]{4}$ ]]
ipcheck(){
 [[ $1 =~ ^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|127\.) && $1 =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || return 1
 local a
 for a in ${1//./ };do (( 10#$a < 256 )) || return 1;done
}
ipcheck "$bind"
me=$(./testnet/cometbft show-node-id --home "$h")
IFS=, read -ra entries <<< "$peers"
declare -A known=()
for entry in "${entries[@]}";do
 [[ $entry =~ ^([0-9a-f]{40})@([0-9.]+):([1-5][0-9]{4})$ ]]
 id=${BASH_REMATCH[1]}; addr=${BASH_REMATCH[2]}
 ipcheck "$addr"
 [[ $id != "$me" && ! -v known[$id] ]]
 known[$id]=yes
done
(( ${#known[@]} >= 2 ))
if [[ $bind != 127.* ]];then
 grep -q '^allow_duplicate_ip = false' "$h/config/config.toml"
fi
./msl chain "$h" "$port" &
app=$!
bft=''
cleanup(){ kill "$app" ${bft:+"$bft"} 2>/dev/null || true;wait || true; }
trap cleanup EXIT
trap 'exit 143' TERM INT
./testnet/cometbft start --home "$h" --proxy_app "tcp://127.0.0.1:$((port+2))" --rpc.laddr "tcp://127.0.0.1:$((port+1))" --rpc.grpc_laddr="" --p2p.laddr "tcp://$bind:$port" --p2p.pex=false --p2p.seeds="" --p2p.persistent_peers "$peers" --log_level error &
bft=$!
wait -n
exit 1
