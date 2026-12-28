#!/usr/bin/env bash
# Local test observer with its own disposable operator key.
set -euo pipefail
home=${1:?observer home}
port=${2:-26659}
[[ "$port" =~ ^[0-9]{4,5}$ ]]
id=$(./msl candidate-id "$home/public.json")
while true;do
 if status=$(curl --max-time 5 -fsS "http://127.0.0.1:$port/v7/status");then
  row=$(jq -r --arg id "$id" '.rows[]|select(.ID==$id)|.Status' <<<"$status")
  case "$row" in
    Active|"Missed vote"|"Review exit") echo "Active membership detected. Stopping candidate pulses.";exit 0;;
  esac
  if bash testnet/pulse.sh "$home" "$port";then sleep 21630;continue;fi
 fi
 sleep 300
done
