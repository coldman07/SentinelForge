#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
[[ $(uname -sm) == 'Linux x86_64' ]] || { echo 'Build on x86-64 Linux' >&2; exit 1; }
[[ -f gateway/internal/dashboard/dist/index.html ]] || { echo 'Run the dashboard build first' >&2; exit 1; }
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
out=$tmp/mainframe
mkdir -p "$out/bin" "$out/wheels" "$out/rules" release
(
  cd gateway
  CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "$out/bin/gateway" .
  CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "$out/bin/event-store" ./cmd/event-store
)
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/detection/target}"
install -m 755 deploy/release-rustc.sh "$tmp/rustc"
export SF_BUILD_ROOT=$PWD RUSTC_WRAPPER="$tmp/rustc" CARGO_PROFILE_RELEASE_STRIP=symbols
# Ensure previous local development builds aren't reused for the release.
export CARGO_TARGET_DIR="$CARGO_TARGET_DIR/distribution"
cargo build --manifest-path detection/Cargo.toml --release --locked
install -m 755 "$CARGO_TARGET_DIR/release/sentinelforge-detection" "$out/bin/detection"
for module in assistant correlation ml; do
  mkdir "$tmp/$module"
  cp -r "$module"/{src,README.md,pyproject.toml} "$tmp/$module/"
done
python3 -m pip wheel --quiet --wheel-dir "$out/wheels" "$tmp"/{ml,correlation,assistant}
python3 -c 'import sys; print("%d.%d" % sys.version_info[:2])' > "$out/python-version"
cp -r rules/sigma/. "$out/rules/"
find "$out/rules" -type f -exec chmod 644 {} +
install -m 644 deploy/mainframe/{*.service,*.target,*.conf,*.example,clickhouse.xml} policy/{response,opa-authz}.rego deploy/README.md LICENSE "$out/"
install -m 755 deploy/mainframe/{install.sh,issue-backend.sh} deploy/issue-identity.sh "$out/"
tar --owner=0 --group=0 -C "$out" -czf release/sentinelforge-mainframe-linux-x86_64.tar.gz .
