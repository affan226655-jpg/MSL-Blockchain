#!/usr/bin/env bash
# Run on the isolated issuer, with its own unique directory for each pair.
set -euo pipefail
umask 077
dir=${1:?private issuer directory}
if ! test -d "$dir";then
 mkdir -m700 "$dir";mkdir "$dir/validator" "$dir/signer"
 openssl req -new -newkey ed25519 -nodes -x509 -days 365 -subj /CN=MSL6-pair -keyout "$dir/ca.key" -out "$dir/ca.pem" -addext basicConstraints=critical,CA:TRUE
fi
for role in validator signer;do
 d=$dir/$role
 if test -f "$d/cert.pem" && openssl x509 -checkend 86400 -noout -in "$d/cert.pem";then continue;fi
 usage=clientAuth; if test "$role" = validator;then usage=serverAuth;fi
 openssl req -new -newkey ed25519 -nodes -subj /CN=$role.msl -keyout "$d/next.key" -out "$dir/$role.csr"
 printf "basicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:%s.msl\nextendedKeyUsage=%s\n" "$role" "$usage" >"$dir/ext"
 openssl x509 -req -days 3 -in "$dir/$role.csr" -CA "$dir/ca.pem" -CAkey "$dir/ca.key" -CAcreateserial -extfile "$dir/ext" -out "$d/next.pem"
 openssl verify -CAfile "$dir/ca.pem" "$d/next.pem"
 cp "$dir/ca.pem" "$d/ca.pem"
 mv "$d/next.key" "$d/key.pem";mv "$d/next.pem" "$d/cert.pem"
done
