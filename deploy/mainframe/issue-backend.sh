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
for backend in nats clickhouse opa assistant evidence model; do
  ca="$1/issuers/$backend"
  bash "$issue" init "$ca"
  case "$backend" in
    assistant) destination="$1/clients/assistant/assistant" ;;
    evidence) destination="$1/clients/gateway/evidence" ;;
    *) destination="$1/servers/$backend" ;;
  esac
  mkdir -p "$(dirname "$destination")"
  bash "$issue" server "$ca" 127.0.0.1 "$destination"
  for role in gateway event-store detection ueba correlation assistant; do
    case "$backend/$role" in
      nats/assistant) continue ;;
      nats/*|clickhouse/gateway|clickhouse/event-store|opa/gateway|assistant/gateway|evidence/assistant|model/assistant)
        mkdir -p "$1/clients/$role"
        bash "$issue" client "$ca" "$role" "$1/clients/$role/$backend"
        ;;
    esac
  done
done
