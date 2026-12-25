#!/bin/zsh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export MACOSX_DEPLOYMENT_TARGET=14.0
cd "$ROOT"
FEATURES=()
if [[ "${MIHOMO_UNIFIED:-}" == 1 ]]; then FEATURES=(--features mihomo-preview); fi
cargo rustc "${FEATURES[@]}" --locked --release --manifest-path Sources/CommutatorRouting/Cargo.toml \
    --lib --crate-type staticlib --target aarch64-apple-darwin --target-dir Build/RoutingCore

# SwiftPM does not track files passed through linker flags as build inputs.
if (( $# )); then
    archive=Build/RoutingCore/aarch64-apple-darwin/release/libcommutator_routing.a
    fingerprint="$(shasum -a 256 "$archive")"
    exec "$@" -Xswiftc "-DROUTING_CORE_${fingerprint%% *}"
fi
