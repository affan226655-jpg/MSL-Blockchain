#!/usr/bin/env bash
set -euo pipefail
home=${1:?candidate home}
port=${2:-26659}
[[ "$port" =~ ^[0-9]{4,5}$ ]]
api="http://127.0.0.1:$port"
status=$(curl --max-time 5 -fsS "$api/v7/status")
[[ "$(jq -r .network <<<"$status")" = "$(./msl network-id "$home")" ]]
height=$(jq -er '.height|select(.>0)' <<<"$status")
./msl pulse7 "$home" "$height" | curl --max-time 10 -fsS -H 'Content-Type: application/json' --data-binary @- "$api/v5/submit"
echo
