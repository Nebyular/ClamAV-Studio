#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
APP_PATH="${APP_PATH:-$ROOT_DIR/.build/app/ClamAV Studio.app}"
# Uses a Developer ID from the keychain when there is one, so macOS keeps the
# app's permissions between builds. SIGN_IDENTITY=- forces an ad-hoc signature.
if [[ -z "${SIGN_IDENTITY:-}" ]]; then
  SIGN_IDENTITY="$(security find-identity -v -p codesigning | awk '/Developer ID Application/ { print $2; exit }')"
fi
if [[ -z "$SIGN_IDENTITY" ]]; then
  echo "No Developer ID Application certificate found, so signing ad hoc." >&2
  echo "Other Macs will refuse to open this build." >&2
  SIGN_IDENTITY="-"
fi
ENTITLEMENTS="${ENTITLEMENTS:-$ROOT_DIR/Packaging/ClamAVStudio.entitlements}"

if [[ ! -d "$APP_PATH" ]]; then
  echo "App bundle not found: $APP_PATH" >&2
  exit 1
fi

# Notarization requires a secure timestamp. Ad-hoc signatures cannot carry one.
TIMESTAMP_FLAGS=(--timestamp)
if [[ "$SIGN_IDENTITY" == "-" ]]; then
  TIMESTAMP_FLAGS=(--timestamp=none)
fi

# Sign nested code first, inside out. `--deep` is deprecated for signing
# because it applies the outer entitlements and options to every helper.
codesign \
  --force \
  --options runtime \
  "${TIMESTAMP_FLAGS[@]}" \
  --sign "$SIGN_IDENTITY" \
  "$APP_PATH/Contents/MacOS/ClamAVStudioCLI"

codesign \
  --force \
  --options runtime \
  "${TIMESTAMP_FLAGS[@]}" \
  --entitlements "$ENTITLEMENTS" \
  --sign "$SIGN_IDENTITY" \
  "$APP_PATH"

codesign --verify --deep --strict --verbose=2 "$APP_PATH"
echo "Signed $APP_PATH with identity '$SIGN_IDENTITY'"
