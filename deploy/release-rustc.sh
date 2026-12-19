#!/usr/bin/env bash
# Apply to nested Aya builds too; they set their own CARGO_ENCODED_RUSTFLAGS.
set -eu
compiler=$1
shift
exec "$compiler" "$@" --remap-path-prefix="$SF_BUILD_ROOT=/src" --remap-path-prefix="$HOME=/builder"
