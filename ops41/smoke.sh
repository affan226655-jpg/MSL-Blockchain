#!/usr/bin/env bash
# Isolated loopback drill. One synthetic block and no signing or node processes.
set -euo pipefail
tmp=$(mktemp -d)
pids=()
cleanup(){
 for pid in "${pids[@]}";do kill "$pid" 2>/dev/null || true; done
 wait || true
 rm -rf "$tmp"
}
trap cleanup EXIT
go build -o "$tmp/edge" ./cmd/edge41
go build -o "$tmp/scan" ./cmd/scan40
network=$(printf 'a%.0s' {1..64})
pin=$(printf 'b%.0s' {1..64})
cat > "$tmp/index.json" <<JSON
{"Network":"$network","Pin":"$pin","Archive":true,"Root":"$network","Blocks":[{"Height":1,"Hash":"$pin","Parent":"","Count":0}]}
JSON
cat > "$tmp/edge.json" <<JSON
{"Listen":"127.0.0.1:19701","Role":"scan","Origins":["http://127.0.0.1:19401","http://127.0.0.1:19402"],"Network":"$network","Pin":"$pin"}
JSON
for port in 19401 19402; do
 "$tmp/scan" "$tmp" "$network" "127.0.0.1:$port" &
 pids+=("$!")
done
sleep 1
"$tmp/edge" "$tmp/edge.json" &
pids+=("$!")
sleep 1
for pid in "${pids[@]}"; do kill -0 "$pid";done
base=http://127.0.0.1:19701
get(){ curl --noproxy '*' -fsS --max-time 3 "$base/$1"; }
get metrics | grep 'msl_ready_backends 2'
kill "${pids[0]}";wait "${pids[0]}" || true
get 'v1/search?q=1' | grep -q '"Height":1'
get metrics | grep 'msl_ready_backends 1'
kill "${pids[1]}";wait "${pids[1]}" || true
[[ $(curl --noproxy '*' -s -o /dev/null -w '%{http_code}' "$base/v1/status") == 503 ]]
"$tmp/scan" "$tmp" "$network" 127.0.0.1:19401 &
pids+=("$!")
sleep 6
get 'v1/search?q=1' | grep -q '"Height":1'
echo 'PASS one replica down, both down, automatic recovery'
