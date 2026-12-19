#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
[[ $(uname -sm) == 'Linux x86_64' ]] || { echo 'Build on x86-64 Linux' >&2; exit 1; }
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/agent/sensors-linux/target}/distribution"
install -m 755 deploy/release-rustc.sh "$tmp/rustc"
export SF_BUILD_ROOT=$PWD RUSTC_WRAPPER="$tmp/rustc"
cargo build --quiet --manifest-path agent/sensors-linux/Cargo.toml --release --locked
rm "$tmp/rustc"
install -m 755 "$CARGO_TARGET_DIR/release/sentinelforge-process" "$tmp/sentinelforge-agent"
install -m 755 deploy/agent/linux/install.sh "$tmp/"
install -m 644 deploy/agent/linux/sentinelforge-agent.service deploy/README.md deploy/release.pub LICENSE "$tmp/"
printf '{"version":"%s","sha256":"%s"}\n' \
  "$(tr -d '\r\n' <agent/VERSION)" "$(sha256sum "$tmp/sentinelforge-agent" | cut -d' ' -f1)" >"$tmp/agent.json"
(
  cd gateway
  CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "$tmp/sf-update" ./cmd/update-verify
)
mkdir -p release
tar --owner=0 --group=0 -C "$tmp" -czf release/sentinelforge-agent-linux-x86_64.tar.gz .
