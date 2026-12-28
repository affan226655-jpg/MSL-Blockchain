#!/usr/bin/env bash
set -euo pipefail
umask 077
go mod verify
go vet ./...
make test
go test -run '^$' -fuzz '^FuzzItem6$' -fuzztime=20s -parallel=2 .
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
CGO_ENABLED=1 go build -buildvcs=false -trimpath -o "$tmp/msl" .
cmp msl "$tmp/msl"
govulncheck ./...
govulncheck -mode=binary testnet/cometbft
NODE_PATH="$PWD/wallet5/node_modules" node testnet/wallet-check.cjs
node testnet/bench.cjs
