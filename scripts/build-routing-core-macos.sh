#!/bin/zsh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export MACOSX_DEPLOYMENT_TARGET=14.0
cd "$ROOT"
cargo rustc --locked --release --manifest-path Sources/CommutatorRouting/Cargo.toml \
    --lib --crate-type staticlib --target aarch64-apple-darwin --target-dir Build/RoutingCore
