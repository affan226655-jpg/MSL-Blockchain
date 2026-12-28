#!/usr/bin/env bash
# Work on stopped unified homes only. No key generation, reset or join.
set -euo pipefail
umask 077
mode=${1:?anchor or resume}
D=$(realpath -e "${2:?existing nine-node lab}")
net=${3:?trusted network id}
record=${4:?external anchor path}
[[ $net =~ ^[0-9a-f]{64}$ && ( $mode == anchor || $mode == resume ) ]]
exec 9<"$D";flock -n 9
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
for i in {0..8};do
 h="$D/v$i"
 for path in STORAGE9 founding.json state9.rocks/CURRENT data/blockstore.db/CURRENT data/state.db/CURRENT data/priv_validator_state.json config/config.toml config/genesis.json config/node_key.json config/priv_validator_key.json;do
  [[ -s "$h/$path" ]] || { echo "Missing v$i/$path" >&2;exit 1; }
 done
 [[ ! -e "$h/SAFE" && ! -e "$h/data/SAFE" ]]
 if (( i<8 ));then [[ -s "$h/duty11.key" ]];fi
 [[ $(./msl network-id "$h") == "$net" ]]
 cmp "$D/v0/config/genesis.json" "$h/config/genesis.json"
 (
  cd "$h"
  sha256sum config/genesis.json config/config.toml config/node_key.json config/priv_validator_key.json data/priv_validator_state.json
  if [[ -f duty11.key ]];then sha256sum duty11.key;fi
 ) >>"$tmp/manifest"
 ./msl inspect11 "$h" "$net" "$tmp/s$i" >"$tmp/report$i"
 cat "$tmp/report$i" >>"$tmp/manifest"
 jq -e '.height>0 and .verified' "$tmp/report$i" >/dev/null
done
jq -es 'group_by(.height)|all(.[]; (map(.appHash)|unique|length)==1)' "$tmp"/report? >/dev/null
if [[ $mode == anchor ]];then
 (set -C; cat "$tmp/manifest" >"$record")
 echo "Saved stopped-node fingerprints for $net"
 exit
fi
cmp "$record" "$tmp/manifest" || { echo "Stopped ledger, configuration or signing state changed" >&2;exit 1; }
echo "PASS all nine node fingerprints match"
rm -rf -- "$tmp";trap - EXIT
unset MSL10_FAST MSL7_FAILOVER MSL7_FAST_LAB MSL_TEST_PKI
export MSL_RESUME_ONLY=yes
exec bash testnet/local11.sh "$D"
