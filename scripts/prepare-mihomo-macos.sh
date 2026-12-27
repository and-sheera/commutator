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
echo "94b302949b12263ca978564aeaf94b8c8002abd3e4270b15ab5adf914b54a606  LICENSE" | shasum -a 256 -c -
./mihomo -v | grep -Fi "v$VERSION"
