#!/usr/bin/env bash
# Run offline against an isolated, stopped copy. No network destinations.
set -euo pipefail
umask 077
home=$(realpath -e -- "${1:?stopped MSL home}")
vault=$(realpath -e -- "${2:?initialized local Restic repository}")
password=$(realpath -e -- "${RESTIC_PASSWORD_FILE:?separate password file}")
[[ -d $home && -d $vault && -f $password && -s $password && -f $vault/config ]]
[[ $home != / && $vault != / && $vault/ != "$home/"* && $home/ != "$vault/"* ]]
[[ $password != "$home/"* && $password != "$vault/"* ]]
[[ $(stat -c %a "$password") == 600 || $(stat -c %a "$password") == 400 ]]
[[ -z ${RESTIC_PASSWORD_COMMAND:-} && -z ${RESTIC_PASSWORD:-} ]]
net=$(jq -er .Network ops12/observer.json)
[[ ${OFFLINE_CONFIRMED:-} == "$net" ]]
exec 9<"$home"
flock -n 9
for file in founding.json STORAGE9 config/genesis.json config/priv_validator_key.json config/node_key.json data/priv_validator_state.json state9.rocks/CURRENT duty11.key operator.key;do
 [[ -s "$home/$file" && -f "$home/$file" && ! -L "$home/$file" ]]
done
[[ -d $home/data/blockstore.db && -d $home/data/state.db ]]
[[ -z $(find "$home" -type l -print -quit) ]]
[[ $(./msl network-id "$home") == "$net" && $(./msl pin "$home") == "$(jq -er .Pin ops12/observer.json)" ]]
# Run with an explicit local repository and isolated configuration.
safe_restic(){
 env -i PATH="$PATH" HOME="$HOME" restic --no-cache -r "$vault" --password-file "$password" "$@"
}
safe_restic backup --tag "cold-$net" "$home"
safe_restic check --read-data
