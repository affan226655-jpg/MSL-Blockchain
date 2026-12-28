#!/usr/bin/env bash
set -eu
GOOS=js GOARCH=wasm go build -tags=purego,force64bit -buildvcs=false -trimpath -ldflags='-s -w' -o wallet5/web/proof.wasm ./wasm6
cp "$(go env GOROOT)/lib/wasm/wasm_exec.js" wallet5/web/
cp "$(go env GOROOT)/LICENSE" wallet5/Go-LICENSE
