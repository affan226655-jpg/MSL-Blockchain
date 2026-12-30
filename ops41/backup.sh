#!/usr/bin/env bash
# On the backup host, use a dedicated read-only copy of public projections.
set -euo pipefail
umask 077
: "${RESTIC_PASSWORD_FILE:?}" "${RESTIC_REPOSITORY:?}"
view=$(realpath -e -- "${1:?view}")
[[ -f "$view/index.json" && ! -L "$view/index.json" ]]
[[ -s "$RESTIC_PASSWORD_FILE" && ! -L "$RESTIC_PASSWORD_FILE" ]]
[[ $(stat -c %a "$RESTIC_PASSWORD_FILE") =~ ^(400|600)$ ]]
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cp -- "$view/index.json" "$tmp/index.json"
cd "$tmp"
id=$(restic backup --json --tag msl-scan41 index.json | jq -er 'select(.message_type=="summary")|.snapshot_id')
[[ "$id" =~ ^[0-9a-f]{8,64}$ ]]
restic dump "$id" /index.json | cmp - index.json
echo "Verified projection backup $id"
