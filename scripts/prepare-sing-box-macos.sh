#!/bin/zsh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VERSION=1.14.9
SHA=eabde74438348b7e4566515eb76a7b575578fd38578189ecbd98586e50c462b5
ARCHIVE="sing-box-$VERSION-darwin-arm64"
OUT="$ROOT/Build/SingBoxNative/engine"
mkdir -p "$OUT"
WORK="$(mktemp -d "$OUT/download.XXXXXXXX")"
trap '/bin/rm -rf -- "$WORK"' EXIT
cd "$OUT"
if [[ ! -f "$ARCHIVE.tar.gz" ]]; then
    /usr/bin/curl --fail --location --proto '=https' --proto-redir '=https' --retry 2 \
        "https://github.com/SagerNet/sing-box/releases/download/v$VERSION/$ARCHIVE.tar.gz" -o "$WORK/archive"
    print -r -- "$SHA  $WORK/archive" | /usr/bin/shasum -a 256 -c -
    mv "$WORK/archive" "$ARCHIVE.tar.gz"
fi
print -r -- "$SHA  $ARCHIVE.tar.gz" | /usr/bin/shasum -a 256 -c -
/usr/bin/tar -xzf "$ARCHIVE.tar.gz" -C "$WORK" "$ARCHIVE/sing-box" "$ARCHIVE/LICENSE"
/usr/bin/lipo "$WORK/$ARCHIVE/sing-box" -verify_arch arm64
/usr/bin/install -m 0755 "$WORK/$ARCHIVE/sing-box" "$OUT/sing-box"
/usr/bin/install -m 0644 "$WORK/$ARCHIVE/LICENSE" "$OUT/LICENSE"
"$OUT/sing-box" version | /usr/bin/grep -Fx "sing-box version $VERSION"
