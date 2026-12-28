#!/usr/bin/env bash
set -eu
D=$1
action=$2
epoch=$3
digest=$(./msl candidate-id "$D/v4/public.json")
for i in 0 1 2 3;do ./msl endorse "$D/v$i" "$D/v4/public.json" "$digest" "$action" "$epoch" "$D/$epoch-$i.vote" "${@:4}";done
./msl motion "$D/v0" "$D"/"$epoch"-*.vote >"$D/proposal"
curl -fsS -H 'Content-Type: application/json' --data-binary @"$D/proposal" http://127.0.0.1:31003/v5/submit
echo
