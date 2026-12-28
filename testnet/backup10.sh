#!/usr/bin/env bash
# Run periodically with three already mounted storage targets per node.
set -euo pipefail
umask 077
home=${1:?home}; manifest=${2:?trusted local catalog};shift 2
[[ $# == 3 && -d $manifest ]]
network=$(./msl network-id "$home")
shopt -s nullglob
for file in "$home"/msl6-"$network"-*.archive; do
 name=${file##*/};record=$manifest/$name.sha256
 if [[ -f $record ]]; then
  read -r digest <"$record"
  [[ $digest == "$(./msl10 digest "$file")" ]] || { echo "Source mismatch $name" >&2;exit 1; }
  ./msl10 repair "$file" "$digest" "$@"
 else
  digest=$(./msl10 digest "$file")
  ./msl10 distribute "$file" "$digest" "$@"
  tmp=$(mktemp "$manifest/.record.XXXXXXXX")
  echo "$digest" >"$tmp";ln "$tmp" "$record";rm "$tmp"
 fi
 echo "Checked $name"
done
