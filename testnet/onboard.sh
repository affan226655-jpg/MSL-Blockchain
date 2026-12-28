#!/usr/bin/env bash
set -euo pipefail
umask 077
D=${1:?fresh lab path}
export MSL7_FAST_LAB=yes
if [[ ${2:-} == failover ]];then export MSL7_FAILOVER=yes;fi
bash testnet/demo.sh "$D" "p5$(openssl rand -base64 32|tr '+/' '-_'|tr -d '=')" &
pid=$!
trap 'kill "$pid" 2>/dev/null || true; wait || true' EXIT
status(){ curl -fsS http://127.0.0.1:31003/v7/status; }
until7(){
 for i in {1..70};do if status 2>/dev/null|jq -e "$1" >/dev/null;then return;fi;sleep 1;done
 status;exit 1
}
until7 '.height>=6 and .ledger.Lab'
for j in 1 2 3;do
 bash testnet/pulse.sh "$D/v4" 31043
 until7 ".rows|any(.Status!=\"Active\" and .Checks==$j and .Score == -1)"
 sleep 3
done
until7 '.rows|any(.Status=="Review ready")'
echo 'PASS registration and qualification'
bash testnet/membership.sh "$D" review 0 "$(openssl rand -hex 32)"
until7 '.best!="" and .epoch==1'
echo 'PASS standby quorum'
sleep 4
if [[ ${2:-} == failover ]];then
 old=$(./msl candidate-id "$D/v3/public.json")
 proc=$(cat "$D/v3.labpid")
 grep -zFxq "$D/v3" "/proc/$proc/cmdline"
 kill -TERM "$proc"
 until7 ".rows|any(.ID==\"$old\" and .Status==\"Review exit\")"
 next=$(status |jq -er '.best|select(length==64)')
 echo 'PASS missed vote detection'
 for i in 0 1 2;do
 ./msl endorse "$D/v$i" "$D/v3/public.json" "$old" swap 1 "$D/swap$i" "$next"
 done
 ./msl motion "$D/v0" "$D"/swap[012] | curl -fsS -H 'Content-Type: application/json' --data-binary @- http://127.0.0.1:31003/v5/submit
 until7 ".active==4 and .epoch==2 and (.rows|any(.ID==\"$next\" and .Status==\"Active\" and .Checks>=2))"
 curl -fsS http://127.0.0.1:31001/validators | jq -e --arg k "$(jq -r .Validator "$D/v4/public.json")" '(.result.validators|length)==4 and (.result.validators|any(.pub_key.value==$k))'
 echo 'PASS quorum replacement and new signer votes'
 exit
fi
bash testnet/membership.sh "$D" add 1
until7 '.active==5 and .epoch==2'
sleep 5
status|jq '{height,active,quorum,epoch,rows,events:.ledger.Events}'
curl -fsS http://127.0.0.1:31001/validators|jq -e '.result.validators|length==5'
echo 'PASS five live Comet validators'
