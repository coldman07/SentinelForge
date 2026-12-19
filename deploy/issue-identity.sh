#!/usr/bin/env bash
# Run on a trusted provisioning host. Never distribute the issuer directory.
set -euo pipefail
umask 077
fail() { echo "$*" >&2; exit 2; }
[[ $# -ge 2 ]] || fail "Usage: $0 init ISSUER | {server|agent|client} ISSUER NAME OUTPUT"
role=$1
issuer=$2
if [[ $role == init && $# == 2 ]]; then
  mkdir -m 700 "$issuer"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -sha256 \
    -days 1825 -subj '/CN=SentinelForge endpoint CA' \
    -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' -addext 'keyUsage=critical,keyCertSign,cRLSign' \
    -keyout "$issuer/ca.key" -out "$issuer/ca.crt"
  exit
fi
[[ $# == 4 && $3 =~ ^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$ ]] || fail 'Specify a DNS name or exact host ID and a new output directory'
name=$3
out=$4
case "$role" in
  server)
    usage=serverAuth
    san="DNS:$name"
    if [[ $name =~ ^[0-9.]+$ ]]; then san="IP:$name"; fi
    ;;
  agent)
    usage=clientAuth
    san="URI:urn:sentinelforge:host:$name"
    ;;
  client)
    usage=clientAuth
    san="URI:urn:sentinelforge:service:$name"
    ;;
  *) fail 'Unknown identity type' ;;
esac
openssl x509 -in "$issuer/ca.crt" -checkend 7776000 -noout
mkdir -m 700 "$out"
install -m 644 "$issuer/ca.crt" "$out/ca.crt"
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=${role}-${name:0:54}" \
  -keyout "$out/$role.key" -out "$out/request.csr"
openssl x509 -req -in "$out/request.csr" -CA "$issuer/ca.crt" -CAkey "$issuer/ca.key" \
  -set_serial "0x$(openssl rand -hex 16)" -days 90 -sha256 -out "$out/$role.crt" -extfile /dev/stdin <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=$usage
subjectAltName=$san
EOF
rm "$out/request.csr"
openssl verify -CAfile "$out/ca.crt" "$out/$role.crt"
