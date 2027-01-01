#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
APP_PATH="${APP_PATH:-$ROOT_DIR/.build/app/ClamAV Studio.app}"
ARCHIVE_PATH="${ARCHIVE_PATH:-$ROOT_DIR/.build/app/ClamAV Studio.zip}"
DMG_PATH="${DMG_PATH:-}"
KEYCHAIN_PROFILE="${KEYCHAIN_PROFILE:-}"

# Credentials come only from a notarytool keychain profile, so the app-specific
# password never appears in a command line where `ps` could read it. Create one
# once with (it prompts for the password):
#   xcrun notarytool store-credentials clamav-studio-notary --apple-id YOU --team-id TEAMID
if [[ -z "$KEYCHAIN_PROFILE" ]]; then
  echo "Set KEYCHAIN_PROFILE to a profile created with 'xcrun notarytool store-credentials'." >&2
  exit 2
fi

if [[ ! -d "$APP_PATH" ]]; then
  echo "App bundle not found: $APP_PATH" >&2
  exit 1
fi

ditto -c -k --keepParent "$APP_PATH" "$ARCHIVE_PATH"
xcrun notarytool submit "$ARCHIVE_PATH" --keychain-profile "$KEYCHAIN_PROFILE" --wait
xcrun stapler staple "$APP_PATH"
xcrun stapler validate "$APP_PATH"
echo "Notarized and stapled $APP_PATH"

# Order for a release: build-app -> sign-app -> notarize-app -> build-dmg
# (with DMG_SIGN_IDENTITY) -> DMG_PATH=... notarize-app to notarize the DMG too.
if [[ -n "$DMG_PATH" ]]; then
  if [[ ! -f "$DMG_PATH" ]]; then
    echo "DMG not found: $DMG_PATH" >&2
    exit 1
  fi
  xcrun notarytool submit "$DMG_PATH" --keychain-profile "$KEYCHAIN_PROFILE" --wait
  xcrun stapler staple "$DMG_PATH"
  xcrun stapler validate "$DMG_PATH"
  # Only the file name, so the builder's folders don't end up in a published file.
  (cd "$(dirname "$DMG_PATH")" && shasum -a 256 "$(basename "$DMG_PATH")") > "$DMG_PATH.sha256"
  echo "Notarized and stapled $DMG_PATH"
fi
