#!/usr/bin/env bash
set -euo pipefail
[[ $# == 2 && $1 =~ ^https://[a-zA-Z0-9.-]+(:[0-9]{1,5})?/v1/events$ ]] ||
  { echo "Usage: $0 https://mainframe.example:8443/v1/events /path/to/agent-identity" >&2; exit 2; }
[[ $EUID == 0 && $(uname -sm) == 'Linux x86_64' ]] || { echo 'Requires root on Linux x86-64' >&2; exit 1; }
root=/etc/sentinelforge-agent
binary=/usr/local/sbin/sentinelforge-agent
updater=/usr/local/sbin/sf-update
unit=/etc/systemd/system/sentinelforge-agent.service
for dest in "$root" "$binary" "$updater" "$unit"; do
  [[ ! -e $dest && ! -L $dest ]] || { echo "Existing installation at $dest; refusing to overwrite" >&2; exit 1; }
done
here=$(cd "$(dirname "$0")" && pwd)
trace=/sys/kernel/tracing/events/syscalls
[[ -d $trace ]] || trace=/sys/kernel/debug/tracing/events/syscalls
for call in execve openat unlinkat renameat write close connect; do
  for edge in enter exit; do
    [[ -r "$trace/sys_${edge}_${call}/format" ]] || { echo "Missing tracepoint $edge/$call" >&2; exit 1; }
  done
done
export SF_MTLS_REQUIRED=true SF_GATEWAY_URL="$1" SF_GATEWAY_CA_FILE="$2/ca.crt"
export SF_GATEWAY_CERT_FILE="$2/agent.crt" SF_GATEWAY_KEY_FILE="$2/agent.key"
"$here/sentinelforge-agent" --check
install -d -m 700 "$root"
install -m 600 "$2"/{ca.crt,agent.crt,agent.key} "$root/"
install -m 600 "$here"/{release.pub,agent.json} "$root/"
printf 'SF_GATEWAY_URL=%s\n' "$1" > "$root/sensor.env"
install -Dm 755 "$here/sentinelforge-agent" "$binary"
install -Dm 755 "$here/sf-update" "$updater"
"$updater" check-installed
install -m 644 "$here/sentinelforge-agent.service" "$unit"
systemctl daemon-reload
systemctl enable --now sentinelforge-agent.service
systemctl is-active sentinelforge-agent.service
