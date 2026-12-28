#!/usr/bin/env bash
set -eu
umask 077
home=${1:?Specify a new private home directory}
wallet=${2:?Supply your public p5 address}
[[ "$wallet" =~ ^p5[A-Za-z0-9_-]{43}$ ]] || exit 1
if [[ ${MSL_TOKEN_ENROLL:-} == yes ]];then : "${MSL_MODULE:?}" "${MSL_PIN_FILE:?}" "${MSL_TOKEN:?}";fi
mkdir -m700 "$home"
install -m755 msl "$home/msl"
install -m755 testnet/cometbft "$home/cometbft"
"$home/cometbft" init --home "$home"
if [[ ${MSL_TOKEN_ENROLL:-} == yes ]];then "$home/msl" hsm-init "$home";fi
"$home/msl" founder "$home" "$wallet"
"$home/cometbft" show-node-id --home "$home"
"$home/msl" candidate-id "$home/public.json"
echo 'Record the peer ID and candidate digest above. Share only public.json and the peer address.'
