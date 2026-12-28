#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ ${1:-} != sandbox ]];then echo 'BLOCKED. Only sandbox is supported. No banking adapter or mainnet deployment.' >&2;exit 2;fi
for f in msl testnet/cometbft wallet5/web/proof.wasm;do test -s "$f";done
if test -f SHA256SUMS;then sha256sum -c --quiet SHA256SUMS;else exit 1;fi
./msl model81 report
echo "PASS local artifact integrity. The bundled checksums are not an independent signature."
echo "Mainnet disabled. External audit, validated financial data, approved payment rails and deployment authorization are absent."
