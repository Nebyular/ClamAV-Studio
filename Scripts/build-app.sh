#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
PRODUCT_NAME="ClamAVStudio"
CLI_NAME="ClamAVStudioCLI"
APP_NAME="ClamAV Studio"
BUNDLE_IDENTIFIER="${BUNDLE_IDENTIFIER:-io.github.nebyular.clamavstudio}"
# VERSION is the single source of truth for the marketing version.
MARKETING_VERSION="${MARKETING_VERSION:-$(tr -d '[:space:]' < "$ROOT_DIR/VERSION")}"
BUILD_NUMBER="${BUILD_NUMBER:-3}"
# Release DMGs are Apple silicon only; the in-app updater looks for an arm64 asset.
ARCH="${ARCH:-arm64}"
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
BUNDLE_IDENTIFIER_PLIST="$(xml_escape "$BUNDLE_IDENTIFIER")"
MARKETING_VERSION_PLIST="$(xml_escape "$MARKETING_VERSION")"
BUILD_NUMBER_PLIST="$(xml_escape "$BUILD_NUMBER")"

BUILD_FLAGS+=(--arch "$ARCH")
if [[ "${SWIFTPM_DISABLE_SANDBOX:-0}" == "1" ]]; then
  BUILD_FLAGS+=(--disable-sandbox)
fi

cd "$ROOT_DIR"

if [[ ! -f "$ROOT_DIR/Resources/AppIcon.icns" ]]; then
  bash "$ROOT_DIR/Scripts/generate-app-icon.sh"
fi

# The ${array[@]+...} form keeps macOS's bash 3.2 happy under `set -u`
# when the array is empty.
swift build -c "$CONFIGURATION" ${BUILD_FLAGS[@]+"${BUILD_FLAGS[@]}"}
BIN_DIR="$(swift build -c "$CONFIGURATION" --show-bin-path ${BUILD_FLAGS[@]+"${BUILD_FLAGS[@]}"})"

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
# The Shortcuts app reads the actions from this metadata. Xcode makes it for app
# targets, but SwiftPM doesn't, so the app is built without them if it can't run.
INTERMEDIATES="$(find "$ROOT_DIR/.build" -type d -ipath "*/$CONFIGURATION/$PRODUCT_NAME-p.build/Objects-normal/$ARCH" -print -quit 2>/dev/null || true)"
if [[ -n "$INTERMEDIATES" ]] && xcrun -f appintentsmetadataprocessor >/dev/null 2>&1; then
  METADATA_DIR="$(mktemp -d)"
  find "$INTERMEDIATES" -name "*.swiftconstvalues" > "$METADATA_DIR/constvalues"
  xcrun appintentsmetadataprocessor \
    --output "$RESOURCES_DIR" \
    --toolchain-dir "$(dirname "$(dirname "$(dirname "$(xcrun -f swiftc)")")")" \
    --module-name "$PRODUCT_NAME" \
    --sdk-root "$(xcrun --sdk macosx --show-sdk-path)" \
    --xcode-version "$(xcodebuild -version | awk '/Build version/ { print $3 }')" \
    --platform-family macOS \
    --deployment-target 13.0 \
    --target-triple "$ARCH-apple-macos13.0" \
    --source-file-list "$INTERMEDIATES/$PRODUCT_NAME.SwiftFileList" \
    --swift-const-vals-list "$METADATA_DIR/constvalues" \
    --no-app-shortcuts-localization \
    --app-shortcuts-app-name-override \
    --force
  rm -rf "$METADATA_DIR"
fi
if [[ ! -d "$RESOURCES_DIR/Metadata.appintents" ]]; then
  echo "warning: built without Shortcuts actions" >&2
fi

cp "$ROOT_DIR/LICENSE" "$RESOURCES_DIR/LICENSE.txt"
cp "$ROOT_DIR/NOTICE" "$RESOURCES_DIR/NOTICE.txt"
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
  <string>$BUNDLE_IDENTIFIER_PLIST</string>
  <key>CFBundleDocumentTypes</key>
  <array>
    <dict>
      <key>CFBundleTypeName</key>
      <string>Files and Folders to Scan</string>
      <key>CFBundleTypeRole</key>
      <string>Viewer</string>
      <key>LSHandlerRank</key>
      <string>Alternate</string>
      <key>LSItemContentTypes</key>
      <array>
        <string>public.item</string>
        <string>public.folder</string>
      </array>
    </dict>
  </array>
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
  <string>$MARKETING_VERSION_PLIST</string>
  <key>CFBundleVersion</key>
  <string>$BUILD_NUMBER_PLIST</string>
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
  <key>NSServices</key>
  <array>
    <dict>
      <key>NSMenuItem</key>
      <dict>
        <key>default</key>
        <string>Scan with ClamAV Studio</string>
      </dict>
      <key>NSMessage</key>
      <string>scanFiles</string>
      <key>NSPortName</key>
      <string>$APP_NAME</string>
      <key>NSRequiredContext</key>
      <dict/>
      <key>NSSendFileTypes</key>
      <array>
        <string>public.item</string>
      </array>
    </dict>
  </array>
  <key>NSSupportsAutomaticGraphicsSwitching</key>
  <true/>
  <key>NSSupportsSuddenTermination</key>
  <false/>
</dict>
</plist>
PLIST

echo "Built $APP_DIR"
