#!/usr/bin/env bash
# Linux twin of fetch-zapret.ps1: downloads the official zapret release and copies the Linux files
# RustyDPI embeds into vendor/zapret, checking each against the SHA-256 that src/bypass.rs checks at run time.
set -euo pipefail
ver=v72.13
root=$(cd "$(dirname "$0")/.." && pwd)
dl=$root/vendor/dl out=$root/vendor/zapret
mkdir -p "$dl" "$out"
zip=$dl/zapret-$ver.zip
[[ -f $zip ]] || curl -fsSL -o "$zip" "https://github.com/bol-van/zapret/releases/download/$ver/zapret-$ver.zip"
x=$(mktemp -d); trap 'rm -rf "$x"' EXIT
bsdtar -xf "$zip" -C "$x" 2>/dev/null || unzip -q "$zip" -d "$x"
base=$x/zapret-$ver
declare -A files=(
  [binaries/linux-x86_64/nfqws]=f34615964d7321650197cd69d3f7cbfdaabe8118b5a0d57c6e41dccdff658999
  [files/fake/tls_clienthello_www_google_com.bin]=936c2bee4cfb80aa3c426b2dcbcc834b3fbcd1adb17172959dc569c73a14275c
  [files/fake/quic_initial_www_google_com.bin]=f4589c57749f956bb30538197a521d7005f8b0a8723b4707e72405e51ddac50a
)
for f in "${!files[@]}"; do
  h=$(sha256sum "$base/$f" | cut -d' ' -f1)
  [[ $h == "${files[$f]}" ]] || { echo "hash mismatch for $f ($h)" >&2; exit 1; }
  install -m 644 "$base/$f" "$out/"
done
chmod 755 "$out/nfqws"
install -m 644 "$base/docs/LICENSE.txt" "$out/ZAPRET-LICENSE.txt"
echo "zapret $ver Linux files ready in $out"
