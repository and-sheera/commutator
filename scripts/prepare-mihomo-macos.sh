#!/bin/zsh
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DIR="$ROOT/Build/MihomoUnified/engine"
mkdir -p "$DIR"
cd "$DIR"
VERSION=1.19.35
ARCHIVE="mihomo-darwin-arm64-v$VERSION.gz"
if [[ ! -f "$ARCHIVE" ]]; then
    curl -fsSL "https://github.com/MetaCubeX/mihomo/releases/download/v$VERSION/$ARCHIVE" -o "$ARCHIVE.tmp"
    mv "$ARCHIVE.tmp" "$ARCHIVE"
fi
echo "82964a173f0c8741e22cf361dd9b78da1e8840c02ec0a1af6b5aa849a684aed7  $ARCHIVE" | shasum -a 256 -c -
gzip -dc "$ARCHIVE" > mihomo.tmp
chmod 755 mihomo.tmp
mv mihomo.tmp mihomo
curl -fsSL "https://raw.githubusercontent.com/MetaCubeX/mihomo/v$VERSION/LICENSE" -o LICENSE
# Pin the raw file at the release tag. The Windows copy has three extra trailing LFs.
echo "3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986  LICENSE" | shasum -a 256 -c -
./mihomo -v | grep -Fi "v$VERSION"
