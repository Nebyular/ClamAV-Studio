#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"

cd "$ROOT_DIR"
export CLANG_MODULE_CACHE_PATH="$ROOT_DIR/.build/module-cache"
export SWIFTPM_MODULECACHE="$ROOT_DIR/.build/module-cache"
swift Scripts/generate-app-icon.swift

declare -a ICON_SIZES=(
  "16 icon_16x16.png"
  "32 icon_16x16@2x.png"
  "32 icon_32x32.png"
  "64 icon_32x32@2x.png"
  "128 icon_128x128.png"
  "256 icon_128x128@2x.png"
  "256 icon_256x256.png"
  "512 icon_256x256@2x.png"
  "512 icon_512x512.png"
  "1024 icon_512x512@2x.png"
)

rm -rf "$ROOT_DIR/Resources/AppIcon.iconset"
mkdir -p "$ROOT_DIR/Resources/AppIcon.iconset"

for spec in "${ICON_SIZES[@]}"; do
  read -r pixels filename <<< "$spec"
  sips -z "$pixels" "$pixels" "$ROOT_DIR/Resources/AppIcon-1024.png" \
    --out "$ROOT_DIR/Resources/AppIcon.iconset/$filename" >/dev/null
done

# The Swift packer keeps icon generation deterministic in managed shells where
# iconutil can reject otherwise well-formed generated iconsets.
swift Scripts/build-icns.swift

echo "Built Resources/AppIcon.icns"
