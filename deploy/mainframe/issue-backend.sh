#!/usr/bin/env bash
# Run offline on the provisioning host, never inside a service account.
set -euo pipefail
umask 077
[[ $# == 1 ]] || { echo "Usage: $0 NEW_PKI_DIRECTORY" >&2; exit 2; }
here=$(cd "$(dirname "$0")" && pwd)
issue=$here/issue-identity.sh
[[ -f $issue ]] || issue=$here/../issue-identity.sh
mkdir -m 700 "$1"
mkdir "$1"/{issuers,servers,clients}
for backend in nats clickhouse opa; do
  ca="$1/issuers/$backend"
  bash "$issue" init "$ca"
  bash "$issue" server "$ca" 127.0.0.1 "$1/servers/$backend"
  for role in gateway event-store detection ueba correlation; do
    case "$backend/$role" in
      nats/*|clickhouse/gateway|clickhouse/event-store|opa/gateway)
        mkdir -p "$1/clients/$role"
        bash "$issue" client "$ca" "$role" "$1/clients/$role/$backend"
        ;;
    esac
  done
done
