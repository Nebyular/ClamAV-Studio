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

On first launch, a setup assistant checks whether ClamAV is installed and
whether definitions are ready, and lets you choose the Simple or Advanced
interface. Reopen it any time from Home while setup needs attention.

ClamAV Studio does not bundle ClamAV and does not move or delete files unless
you explicitly choose a quarantine or delete action.
NOTE

# Older versions of diskutil can't name the volume, so they use hdiutil instead.
DISKUTIL_HELP="$(diskutil image create from --help 2>&1 || true)"
if [[ "$DISKUTIL_HELP" == *--volumeName* ]]; then
  diskutil image create from \
    --format UDZO \
    --volumeName "$VOLUME_NAME" \
    "$STAGE_DIR" \
    "$DMG_PATH"
else
  hdiutil create -format UDZO -volname "$VOLUME_NAME" -srcfolder "$STAGE_DIR" "$DMG_PATH"
fi

if [[ -n "$DMG_SIGN_IDENTITY" ]]; then
  codesign --force --sign "$DMG_SIGN_IDENTITY" "$DMG_PATH"
fi

# Only the file name, so the builder's folders don't end up in a published file.
(cd "$(dirname "$DMG_PATH")" && shasum -a 256 "$(basename "$DMG_PATH")") > "$DMG_PATH.sha256"

echo "Built $DMG_PATH"
echo "Wrote $DMG_PATH.sha256"
