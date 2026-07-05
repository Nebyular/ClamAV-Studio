#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
PRODUCT_NAME="ClamAVStudio"
CLI_NAME="ClamAVStudioCLI"
APP_NAME="ClamAV Studio"
BUNDLE_IDENTIFIER="${BUNDLE_IDENTIFIER:-io.github.nebyular.clamavstudio}"
MARKETING_VERSION="${MARKETING_VERSION:-0.1.0}"
BUILD_NUMBER="${BUILD_NUMBER:-1}"
CONFIGURATION="${CONFIGURATION:-release}"
DEFAULT_GITHUB_REPOSITORY="${DEFAULT_GITHUB_REPOSITORY:-nebyular/ClamAV-Studio}"
GITHUB_REPOSITORY="${GITHUB_REPOSITORY:-}"
APP_RELEASES_URL="${APP_RELEASES_URL:-}"
APP_LATEST_RELEASE_API_URL="${APP_LATEST_RELEASE_API_URL:-}"
BUILD_FLAGS=()

# Release builds normally point at the official repository. Forks and test
# builds can override GITHUB_REPOSITORY or the two explicit URL variables.
derive_github_repository() {
  local remote_url
  remote_url="$(git -C "$ROOT_DIR" remote get-url origin 2>/dev/null || true)"
  remote_url="${remote_url%.git}"

  case "$remote_url" in
    https://github.com/*)
      printf '%s' "${remote_url#https://github.com/}"
      ;;
    git@github.com:*)
      printf '%s' "${remote_url#git@github.com:}"
      ;;
    ssh://git@github.com/*)
      printf '%s' "${remote_url#ssh://git@github.com/}"
      ;;
  esac
}

if [[ -z "$GITHUB_REPOSITORY" ]]; then
  GITHUB_REPOSITORY="$(derive_github_repository)"
fi

if [[ -z "$GITHUB_REPOSITORY" ]]; then
  GITHUB_REPOSITORY="$DEFAULT_GITHUB_REPOSITORY"
fi

if [[ -n "$GITHUB_REPOSITORY" ]]; then
  APP_RELEASES_URL="${APP_RELEASES_URL:-https://github.com/$GITHUB_REPOSITORY/releases}"
  APP_LATEST_RELEASE_API_URL="${APP_LATEST_RELEASE_API_URL:-https://api.github.com/repos/$GITHUB_REPOSITORY/releases/latest}"
fi

# Info.plist is written by this script, so values coming from environment
# variables must be XML-escaped before being inserted.
xml_escape() {
  local value="$1"
  value="${value//&/&amp;}"
  value="${value//</&lt;}"
  value="${value//>/&gt;}"
  value="${value//\"/&quot;}"
  value="${value//\'/&apos;}"
  printf '%s' "$value"
}

APP_RELEASES_URL_PLIST="$(xml_escape "$APP_RELEASES_URL")"
APP_LATEST_RELEASE_API_URL_PLIST="$(xml_escape "$APP_LATEST_RELEASE_API_URL")"

if [[ "${SWIFTPM_DISABLE_SANDBOX:-0}" == "1" ]]; then
  BUILD_FLAGS+=(--disable-sandbox)
fi

cd "$ROOT_DIR"

if [[ ! -f "$ROOT_DIR/Resources/AppIcon.icns" ]]; then
  bash "$ROOT_DIR/Scripts/generate-app-icon.sh"
fi

swift build -c "$CONFIGURATION" "${BUILD_FLAGS[@]}"
BIN_DIR="$(swift build -c "$CONFIGURATION" --show-bin-path "${BUILD_FLAGS[@]}")"

APP_DIR="$ROOT_DIR/.build/app/$APP_NAME.app"
CONTENTS_DIR="$APP_DIR/Contents"
MACOS_DIR="$CONTENTS_DIR/MacOS"
RESOURCES_DIR="$CONTENTS_DIR/Resources"

rm -rf "$APP_DIR"
mkdir -p "$MACOS_DIR" "$RESOURCES_DIR"
cp "$BIN_DIR/$PRODUCT_NAME" "$MACOS_DIR/$PRODUCT_NAME"
cp "$BIN_DIR/$CLI_NAME" "$MACOS_DIR/$CLI_NAME"
cp "$ROOT_DIR/Resources/AppIcon.icns" "$RESOURCES_DIR/AppIcon.icns"
if [[ -f "$ROOT_DIR/Resources/Credits.rtf" ]]; then
  cp "$ROOT_DIR/Resources/Credits.rtf" "$RESOURCES_DIR/Credits.rtf"
fi
printf "APPL????" > "$CONTENTS_DIR/PkgInfo"

cat > "$CONTENTS_DIR/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key>
  <string>en</string>
  <key>CFBundleExecutable</key>
  <string>$PRODUCT_NAME</string>
  <key>CFBundleGetInfoString</key>
  <string>ClamAV Studio GUI Developed by Jack Ford Copyright 2026</string>
  <key>CFBundleIdentifier</key>
  <string>$BUNDLE_IDENTIFIER</string>
  <key>CFBundleIconFile</key>
  <string>AppIcon</string>
  <key>CFBundleDisplayName</key>
  <string>$APP_NAME</string>
  <key>CFBundleInfoDictionaryVersion</key>
  <string>6.0</string>
  <key>CFBundleName</key>
  <string>$APP_NAME</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>$MARKETING_VERSION</string>
  <key>CFBundleVersion</key>
  <string>$BUILD_NUMBER</string>
  <key>CSLatestReleaseAPIURL</key>
  <string>$APP_LATEST_RELEASE_API_URL_PLIST</string>
  <key>CSReleaseURL</key>
  <string>$APP_RELEASES_URL_PLIST</string>
  <key>LSApplicationCategoryType</key>
  <string>public.app-category.utilities</string>
  <key>LSMinimumSystemVersion</key>
  <string>13.0</string>
  <key>NSHumanReadableCopyright</key>
  <string>ClamAV Studio GUI Developed by Jack Ford Copyright 2026</string>
  <key>NSHighResolutionCapable</key>
  <true/>
  <key>NSPrincipalClass</key>
  <string>NSApplication</string>
  <key>NSSupportsAutomaticGraphicsSwitching</key>
  <true/>
  <key>NSSupportsSuddenTermination</key>
  <true/>
</dict>
</plist>
PLIST

echo "Built $APP_DIR"
