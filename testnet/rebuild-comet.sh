#!/usr/bin/env bash
set -euo pipefail
export GOTOOLCHAIN=go1.26.12
src=$(go env GOMODCACHE)/github.com/cometbft/cometbft@v0.38.27
go mod download github.com/cometbft/cometbft@v0.38.27
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cp -R "$src" "$tmp/comet"
chmod -R u+w "$tmp/comet"
dest=$PWD/testnet/cometbft
cd "$tmp/comet"
go get golang.org/x/net@v0.65.0
go get github.com/klauspost/compress@v1.20.2
go build -mod=mod -trimpath -buildvcs=false -o "$tmp/binary" ./cmd/cometbft
if [[ -e "$dest" ]]; then
  cmp "$tmp/binary" "$dest"
else
  install -m755 "$tmp/binary" "$dest"
fi
