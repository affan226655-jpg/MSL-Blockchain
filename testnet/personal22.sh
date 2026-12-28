#!/usr/bin/env bash
# Run from the repository root. All test identities and pin edits stay in a
# private temporary copy. Do not launch against existing node homes.
set -euo pipefail
umask 077
test -x ./msl && test -x testnet/cometbft && test -s wallet5/web/proof.wasm
root=$PWD
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
git ls-files -z | tar --null -T - -cf - | tar -xf - -C "$tmp"
cp msl libengine.a "$tmp"
cp testnet/cometbft "$tmp/testnet/"
cp wallet5/web/proof.wasm "$tmp/wallet5/web/"
cd "$tmp"
sed '/^exec bash testnet\/local11/,$d' testnet/demo11.sh >init.sh
export NODE_PATH="$root/wallet5/node_modules" TZ=UTC
unset MSL_BACKUP_KEY MSL21_AUTO MSL21_HOOK MSL21_SECRET MSL16_TOKEN MSL16_MERCHANT MSL12_DIRECTORY MSL_TEST_PKI MSL_LAB_REPLICA_ROOT
node testnet/personal22.cjs
