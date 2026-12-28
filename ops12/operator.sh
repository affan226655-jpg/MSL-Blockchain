#!/usr/bin/env bash
set -euo pipefail
umask 077
net=$(jq -er .Network ops12/observer.json)
pin=$(jq -er .Pin ops12/observer.json)
case "$1" in
 run)
 h=${NODE_HOME:?}
 for file in STORAGE9 founding.json config/genesis.json config/priv_validator_key.json config/node_key.json data/priv_validator_state.json state9.rocks/CURRENT duty11.key;do
  [[ -s $h/$file ]] || { echo "Missing original $file" >&2;exit 1; }
 done
 [[ -d $h/data/blockstore.db && -d $h/data/state.db && $(./msl network-id "$h") == "$net" && $(./msl pin "$h") == "$pin" ]]
 [[ ${RECOVERY_REVIEWED:-} == "$net" ]]
 exec bash testnet/host10.sh "$h" "$net" "$PRIVATE_IP" "$PORT" "$PEERS"
 ;;
 backup)
 : "${RESTIC_REPOSITORY:?}" "${RESTIC_PASSWORD_FILE:?}" "${ARCHIVE_DIR:?}"
 shopt -s nullglob
 files=()
 for f in "$ARCHIVE_DIR"/msl6-"$net"-*.archive; do
  [[ -f $f && ! -L $f && ${f##*/} =~ ^msl6-$net-[0-9]+\.archive$ ]] || exit 1
  files+=("$f")
  if [[ -f "$f.proof" && ! -L "$f.proof" ]]; then files+=("$f.proof"); fi
 done
 (( ${#files[@]} > 0 )) || exit 1
 exec restic backup --tag "$net" -- "${files[@]}"
 ;;
 observe)
 [[ $PORT =~ ^[1-5][0-9]{4}$ && $REMOTE_ID =~ ^[0-9a-f]{40}$ ]]
 get(){ curl --max-time 5 --fail --silent --show-error "http://127.0.0.1:$((PORT+$1))/$2"; }
 get 1 net_info | jq -e --arg id "$REMOTE_ID" 'any(.result.peers[]; .node_info.id==$id and .is_outbound==false)' >/dev/null
 get 3 v8/economy | jq -ce --arg net "$net" 'select(.network==$net and .verified==true)|{time:now,height,active,signals,emergency}'
 ;;
 *) exit 2;;
esac
