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
install -m 644 deploy/agent/linux/sentinelforge-agent.service deploy/README.md LICENSE "$tmp/"
mkdir -p release
tar --owner=0 --group=0 -C "$tmp" -czf release/sentinelforge-agent-linux-x86_64.tar.gz .
