#!/usr/bin/env bash
set -euo pipefail
umask 077
D=${1:?stopped disposable groups10 lab}
home=$D/g0/v0
export MSL_BACKUP_KEY="$D/key0"
scratch=$(mktemp -d "$D/check.XXXXXXXX")
mkdir "$scratch"/{a,b,c,catalog,observer}
targets=("$scratch/a" "$scratch/b" "$scratch/c")
bash testnet/backup10.sh "$home" "$scratch/catalog" "${targets[@]}"
files=("$home"/*-64.archive)
id=$(./msl10 digest "${files[0]}")
rm "$scratch/c/$id.2"
./msl10 restore "$scratch/rebuilt.archive" "$id" "${targets[@]}"
cmp "${files[0]}" "$scratch/rebuilt.archive"
bash testnet/backup10.sh "$home" "$scratch/catalog" "${targets[@]}"
test -s "$scratch/c/$id.2"
echo broken >"$scratch/b/$id.1"
bash testnet/backup10.sh "$home" "$scratch/catalog" "${targets[@]}"
rm "$scratch/a/$id.0"
./msl10 restore "$scratch/final.archive" "$id" "${targets[@]}"
cp "$home/founding.json" "$scratch/observer/"
root=$(./msl verify9 "$home" 64 | jq -er .selected.appHash)
./msl restore6 "$scratch/observer" "$scratch/final.archive" "$root"
test "$(./msl storage9 "$scratch/observer"|jq -r .appHash)" = "$root"
echo 'PASS parity, loss, corruption, repair, encrypted observer restore and root'
net=$(./msl network-id "$home")
pids=()
trap 'kill "${pids[@]}" 2>/dev/null || true;wait || true' EXIT
for i in {0..4};do ids[i]=$(./testnet/cometbft show-node-id --home "$D/g0/v$i");done
start=$(./msl storage9 "$home"|jq -r .height)
for i in {0..4};do
 peers=""
 for j in {0..4};do if [[ $j != "$i" ]];then peers+=",${ids[j]}@127.0.0.1:$((32000+10*j))";fi;done
 bash testnet/host10.sh "$D/g0/v$i" "$net" 127.0.0.1 "$((32000+10*i))" "${peers:1}" >"$scratch/$i.log" 2>&1 &
 pids+=($!)
done
for i in {1..60};do
 if curl -fsS --max-time 2 http://127.0.0.1:32043/v9/storage 2>/dev/null |jq -e ".height >= $((start+4))" >/dev/null;then
 echo "PASS host launcher, five loopback peers on new ports and observer progress";exit 0
 fi
 sleep 1
done
exit 1
