#!/usr/bin/env bash
set -eu
umask 077
base=${MSL10_BASE:-31000}
[[ $base =~ ^[1-5][0-9]{4}$ ]] || exit 2
D=$1
export PATH="$PWD/testnet:$PATH"
net=$(./msl network-id "$D/v0")
if ! test -f "$D/v8/founding.json";then ./msl join "$D/v8" "$D/v0/founding.json" "$net";fi
export MSL11_PEERS=""
for k in {0..7}; do MSL11_PEERS+="http://127.0.0.1:$((base+10*k+3)),"; done
peers=()
for i in {0..8}; do peers+=("$(cometbft show-node-id --home "$D/v$i")@127.0.0.1:$((base+10*i))");done
pids=()
trap 'kill "${pids[@]}" 2>/dev/null || true;wait || true' EXIT
for i in {0..8};do
 h="$D/v$i"; port=$((base+10*i));others=""
 if [[ ${MSL10_FAST:-} == disposable ]];then sed -i 's/^timeout_commit = .*/timeout_commit = "180ms"/' "$h/config/config.toml";fi
 for j in {0..8};do if [[ $i != "$j" ]];then others="$others,${peers[j]}";fi;done
 if [[ ${MSL_RESUME_ONLY:-} != yes ]];then sed -i -E "s@^proxy_app = .*@proxy_app = \"tcp://127.0.0.1:$((port+2))\"@;s@^laddr = \"tcp://127.0.0.1:[0-9]+\"@laddr = \"tcp://127.0.0.1:$((port+1))\"@;s@^laddr = \"tcp://0.0.0.0:[0-9]+\"@laddr = \"tcp://127.0.0.1:$port\"@;s@^addr_book_strict = .*@addr_book_strict = false@;s@^allow_duplicate_ip = .*@allow_duplicate_ip = true@;s@^pex = .*@pex = false@" "$h/config/config.toml";fi
 if [[ "$i" = 0 && -n "${MSL_TEST_PKI:-}" ]];then
  sed -i "s@^priv_validator_laddr = .*@priv_validator_laddr = \"tcp://127.0.0.1:31999\"@" "$h/config/config.toml"
  ./msl tunnel6 "$MSL_TEST_PKI/validator" 127.0.0.1:31998 127.0.0.1:31999 validator >"$h/server.log" 2>&1 & pids+=($!)
  ./msl tunnel6 "$MSL_TEST_PKI/signer" 127.0.0.1:31997 127.0.0.1:31998 signer >"$h/client.log" 2>&1 & pids+=($!)
  ./msl remote6 "$h" 127.0.0.1:31997 >"$h/signer.log" 2>&1 & pids+=($!)
 fi
 if [[ -n ${MSL_LAB_REPLICA_ROOT:-} ]];then export MSL_REPLICAS="$MSL_LAB_REPLICA_ROOT/v$i"; mkdir -p "$MSL_REPLICAS";fi
 ./msl chain "$h" "$port" >>"$h/app.log" 2>&1 & pids+=($!)
 cometbft start --home "$h" --proxy_app "tcp://127.0.0.1:$((port+2))" --p2p.laddr "tcp://127.0.0.1:$port" --rpc.laddr "tcp://127.0.0.1:$((port+1))" --p2p.persistent_peers "${others:1}" --log_level error >>"$h/bft.log" 2>&1 & pids+=($!)
 if [[ ${MSL7_FAST_LAB:-} == yes && "$i" == 3 ]];then echo "$!" >"$D/v3.labpid";fi
done
echo "Economy http://127.0.0.1:$((base+3))/economy"
echo "Validator console http://127.0.0.1:$((base+3))/validators"
echo "Wallet API http://127.0.0.1:$((base+3))"
echo "Network $net"
echo "Validator pin $(./msl pin "$D/v0")"
if [[ ${MSL7_FAILOVER:-} == yes && ${MSL7_FAST_LAB:-} == yes ]];then wait "${pids[0]}";else wait -n;fi
