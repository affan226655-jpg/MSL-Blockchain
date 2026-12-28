#!/usr/bin/env bash
set -euo pipefail
umask 077
D=${1:?fresh path}
bash testnet/demo.sh "$D" "p5$(openssl rand -base64 32|tr '+/' '-_'|tr -d '=')" &
pid=$!
trap 'kill "$pid" 2>/dev/null || true; wait || true' EXIT
url=http://127.0.0.1:31003
for i in {1..60}; do if curl -fsS "$url/v8/economy" 2>/dev/null|jq -e '.height>4 and .verified' >/dev/null; then break;fi;sleep 1;done
for i in 0 1 2; do ./msl budget8 "$D/v$i" 0 1 fee 50000 - "$D/$i.vote";done
./msl combine8 "$D/v0" "$D"/[012].vote >"$D/packet"
curl -fsS -H 'Content-Type: application/json' --data-binary @"$D/packet" "$url/v5/submit"
sleep 5
curl -fsS "$url/v8/economy"|jq -e '.verified and .seq==1 and .pending.Amount==50000 and .fee=="100000" and .due>0'
test "$(curl -sS -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' --data-binary @"$D/packet" "$url/v5/submit")" = 409
curl -fsS "$url/economy" | grep 'MSL economy' >/dev/null
echo 'PASS treasury queue, delay, replay rejection and local dashboard'
