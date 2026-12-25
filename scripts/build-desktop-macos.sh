#!/bin/zsh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TARGET=aarch64-apple-darwin
OUT="$ROOT/Build/Slint"
LIBRARY="$OUT/$TARGET/release/libcommutator_desktop.dylib"
export MACOSX_DEPLOYMENT_TARGET=14.0
cd "$ROOT"
FLAGS=()
if [[ "${MIHOMO_UNIFIED:-}" == 1 ]]; then FLAGS=(-Xswiftc -DMIHOMO_UNIFIED); fi

cargo rustc --locked --release --manifest-path Sources/CommutatorDesktop/Cargo.toml \
    --lib --crate-type cdylib --target "$TARGET" --target-dir "$OUT" -- -C link-arg=-Wl,-headerpad_max_install_names
install_name_tool -id @rpath/libcommutator_desktop.dylib "$LIBRARY"
/bin/zsh "$ROOT/scripts/build-routing-core-macos.sh" \
    swift build --disable-sandbox -c release --arch arm64 --product VPNRouterApp \
    "${FLAGS[@]}" -Xswiftc -DSLINT_DESKTOP -Xlinker "$LIBRARY" -Xlinker -rpath -Xlinker @executable_path/../Frameworks
