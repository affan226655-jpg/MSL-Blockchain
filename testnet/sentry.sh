#!/usr/bin/env bash
# For stopped nodes in a private test network. Keep ports behind host firewall rules.
set -euo pipefail
umask 077
home=${1:?node home}
peers=${2:?comma separated ID@IP:port entries}
mode=${3:?validator or gateway}
private=${4:-}
[[ "$peers" =~ ^[a-f0-9]{40}@[a-zA-Z0-9.-]+:[0-9]{1,5}(,[a-f0-9]{40}@[a-zA-Z0-9.-]+:[0-9]{1,5})+$ ]] || exit 2
[[ "$mode" = gateway || "$mode" = validator ]] || exit 2
if [[ "$mode" = gateway ]];then
 [[ "$private" =~ ^[a-f0-9]{40}(,[a-f0-9]{40})*$ ]] || exit 2
else
 private=""
fi
file="$home/config/config.toml"
test ! -e "$file.pre-sentry"
cp "$file" "$file.pre-sentry"
sed -i -E "s|^pex = .*|pex = false|;s|^persistent_peers = .*|persistent_peers = \"$peers\"|;s|^private_peer_ids = .*|private_peer_ids = \"$private\"|;s|^allow_duplicate_ip = .*|allow_duplicate_ip = false|;s|^max_num_inbound_peers = .*|max_num_inbound_peers = 32|" "$file"
