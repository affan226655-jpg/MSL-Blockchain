#!/usr/bin/env bash
set -eu
umask 077
export MSL11_UNIFIED=yes
D=${1:?use demo.sh NEW_DIRECTORY P5_WALLET_ADDRESS}
wallet=${2:?Copy a p5 address from the wallet}
[[ "$wallet" =~ ^p5[A-Za-z0-9_-]{43}$ ]] || { echo "Expected a p5 address" >&2;exit 1; }
mkdir "$D"
mkdir "$D/bus"
read -ra funded <<< "${MSL_LAB_ADDRESSES:-}"
for i in {0..8};do
 h=$D/v$i
 ./testnet/cometbft init --home "$h" >/dev/null
 # Additional lab allocations have disposable addresses.
 id=p5$(openssl rand -base64 32|tr '+/' '-_'|tr -d '=')
 if [[ ${#funded[@]} = 8 && $i -lt 8 ]];then id=${funded[i]};fi
 if test "$i" = 0;then id=$wallet;fi
 if [[ $i = 0 && ${MSL_DEMO_TOKEN:-} = yes && -n ${MSL_TEST_PKI:-} ]];then ./msl hsm-init "$h";fi
 if [[ $i == 8 ]];then continue;fi; ./msl founder "$h" "$id"
done
digest=$(./msl roster "$D/list" "$D"/v[0-7]/public.json)
pids=()
for i in {0..7};do
 ./msl ceremony "$D/v$i" "$D/list" "$digest" "$D/bus" >"$D/out$i" 2>&1 &
 pids+=($!)
done
for p in "${pids[@]}";do wait "$p";done
for i in {1..7};do cmp "$D/v0/config/genesis.json" "$D/v$i/config/genesis.json";done
exec bash testnet/local11.sh "$D"
