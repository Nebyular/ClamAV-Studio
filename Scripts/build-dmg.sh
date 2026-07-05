#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
APP_NAME="ClamAV Studio"
APP_PATH="${APP_PATH:-$ROOT_DIR/.build/app/$APP_NAME.app}"
VOLUME_NAME="${VOLUME_NAME:-$APP_NAME}"
DMG_DIR="${DMG_DIR:-$ROOT_DIR/.build/dmg}"
DMG_PATH="${DMG_PATH:-$DMG_DIR/$APP_NAME.dmg}"
STAGE_DIR="$DMG_DIR/stage"
DMG_SIGN_IDENTITY="${DMG_SIGN_IDENTITY:-}"

if [[ ! -d "$APP_PATH" ]]; then
  echo "App bundle not found: $APP_PATH" >&2
  echo "Run Scripts/build-app.sh first." >&2
  exit 1
fi

rm -rf "$STAGE_DIR" "$DMG_PATH" "$DMG_PATH.sha256"
mkdir -p "$STAGE_DIR"

cp -R "$APP_PATH" "$STAGE_DIR/$APP_NAME.app"
ln -s /Applications "$STAGE_DIR/Applications"

cat > "$STAGE_DIR/First Launch.txt" <<NOTE
ClamAV Studio

Drag ClamAV Studio.app to Applications, then open it.

On first launch, open Setup. The app will check whether ClamAV is installed,
whether definitions are ready, and what needs attention before you scan.

ClamAV Studio does not bundle ClamAV and does not move or delete files unless
you explicitly choose a quarantine or delete action.
NOTE

# macOS currently warns that this hdiutil create form is deprecated in favor of
# diskutil image create. Keep this path until the replacement syntax is verified
# on the release machine because it still produces a valid compressed DMG.
hdiutil create \
  -volname "$VOLUME_NAME" \
  -srcfolder "$STAGE_DIR" \
  -ov \
  -format UDZO \
  "$DMG_PATH"

if [[ -n "$DMG_SIGN_IDENTITY" ]]; then
  codesign --force --sign "$DMG_SIGN_IDENTITY" "$DMG_PATH"
fi

shasum -a 256 "$DMG_PATH" > "$DMG_PATH.sha256"

echo "Built $DMG_PATH"
echo "Wrote $DMG_PATH.sha256"
