#!/usr/bin/env bash
set -euo pipefail
[[ $# == 3 ]] || { echo "Usage: $0 /path/to/server-identity /path/to/database.env /path/to/backend/clients" >&2; exit 2; }
[[ $EUID == 0 && $(uname -sm) == 'Linux x86_64' ]] || { echo 'Requires root on Linux x86-64' >&2; exit 1; }
root=/opt/sentinelforge
etc=/etc/sentinelforge
units=/etc/systemd/system
here=$(cd "$(dirname "$0")" && pwd)
[[ ! -e $root && ! -e $etc && ! -e $units/sentinelforge.target && ! -e $units/sentinelforge@.service ]] ||
  { echo 'Existing mainframe installation; refusing to overwrite' >&2; exit 1; }
[[ $(python3 -c 'import sys; print("%d.%d" % sys.version_info[:2])') == "$(cat "$here/python-version")" ]] ||
  { echo "Package requires Python $(cat "$here/python-version") with venv" >&2; exit 1; }
[[ -s $2 ]] && grep -q '^SF_CLICKHOUSE_PASSWORD=.' "$2" &&
  grep -q '^SF_CLICKHOUSE_URL=https://' "$2" && grep -q '^SF_CLICKHOUSE_USER=.' "$2" &&
  ! grep -q 'CHANGE_ME' "$2" && ! grep -qEv '^(SF_CLICKHOUSE_(USER|PASSWORD|URL)=.+|#.*|)$' "$2" ||
  { echo 'Expected only ClickHouse settings and a nonempty password in database.env' >&2; exit 1; }
openssl x509 -checkend 0 -noout -in "$1/server.crt"
openssl x509 -noout -in "$1/ca.crt"
diff -q <(openssl pkey -in "$1/server.key" -pubout) <(openssl x509 -in "$1/server.crt" -pubkey -noout) ||
  { echo 'Server key does not match certificate' >&2; exit 1; }
clients=({gateway,event-store,detection,ueba,correlation}/nats {gateway,event-store}/clickhouse gateway/{opa,assistant,evidence} assistant/{assistant,evidence,model})
kind() {
  case "$1" in
    gateway/evidence|assistant/assistant) echo server ;;
    *) echo client ;;
  esac
}
for pair in "${clients[@]}"; do
  dir="$3/$pair"
  leaf=$(kind "$pair")
  openssl verify -purpose "ssl$leaf" -CAfile "$dir/ca.crt" "$dir/$leaf.crt"
  diff -q <(openssl pkey -in "$dir/$leaf.key" -pubout) <(openssl x509 -in "$dir/$leaf.crt" -pubkey -noout) ||
    { echo "Mismatched key for $pair" >&2; exit 1; }
done
for role in gateway event-store detection ueba correlation assistant; do
  [[ ! -e $units/sentinelforge@$role.service.d ]] || { echo "Existing $role overrides" >&2; exit 1; }
done
curl --silent --show-error --fail --cacert "$3/gateway/clickhouse/ca.crt" \
  --cert "$3/gateway/clickhouse/client.crt" --key "$3/gateway/clickhouse/client.key" \
  --max-time 5 --output /dev/null https://127.0.0.1:8444/ping
install -d -m 755 "$root" "$root/bin" "$root/rules"
install -d -m 700 "$etc"
install -m 600 "$1"/{server.crt,server.key,ca.crt} "$etc/"
install -m 600 "$2" "$etc/database.env"
for pair in "${clients[@]}"; do
  install -d -m 700 "$etc/$pair"
  leaf=$(kind "$pair")
  install -m 600 "$3/$pair"/{ca.crt,"$leaf.crt","$leaf.key"} "$etc/$pair/"
done
install -m 755 "$here/bin/"{gateway,event-store,detection} "$root/bin/"
install -m 644 "$here"/{response,opa-authz}.rego "$root/"
cp -r "$here/rules/." "$root/rules/"
chmod -R a+rX "$root/rules"
umask 022
python3 -m venv "$root/venv"
"$root/venv/bin/pip" install --no-index --find-links "$here/wheels" \
  sentinelforge-ueba sentinelforge-correlation sentinelforge-assistant
ln -s ../venv/bin/sentinelforge-ueba "$root/bin/ueba"
ln -s ../venv/bin/sentinelforge-m6-worker "$root/bin/correlation"
ln -s ../venv/bin/sentinelforge-assistant "$root/bin/assistant"
install -m 644 "$here"/{sentinelforge@.service,sentinelforge.target} "$units/"
install -Dm 644 "$here/assistant.conf" "$units/sentinelforge@assistant.service.d/config.conf"
for role in gateway event-store detection ueba correlation; do
  install -Dm 644 "$here/service-tls.conf" "$units/sentinelforge@$role.service.d/service-tls.conf"
done
for role in gateway event-store; do
  install -Dm 644 "$here/$role.conf" "$units/sentinelforge@$role.service.d/config.conf"
  install -Dm 644 "$here/database-tls.conf" "$units/sentinelforge@$role.service.d/database-tls.conf"
done
systemctl daemon-reload
systemctl enable --now sentinelforge.target
curl --silent --show-error --fail --retry 10 --retry-delay 2 --retry-all-errors \
  --output /dev/null http://127.0.0.1:8080/readyz
for role in gateway event-store detection ueba correlation; do
  systemctl is-active "sentinelforge@$role.service"
done
echo 'Mainframe console: http://127.0.0.1:8080/   Agent ingestion: HTTPS 8443'
