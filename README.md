# ClamAV Studio

ClamAV Studio is a native macOS app for running local ClamAV scans without making users learn command-line flags or config paths first.

It is built with SwiftUI and AppKit integration, so the app uses platform-native sidebars, toolbars, grouped settings, save panels, notifications, accessibility behavior, and system materials instead of a web wrapper.

<p>
  <img src="docs/images/overview.png" alt="ClamAV Studio overview screen" width="49%">
  <img src="docs/images/scan.png" alt="ClamAV Studio scan screen" width="49%">
</p>

## Status

Version `0.2.0` is the current release line. `0.3.0` (this branch) adds the fast scan engine, Simple and Advanced interfaces, scan presets and macOS-aware scanning. See `CHANGELOG.md`.

The `0.2.0` DMG is ad-hoc signed, so macOS refuses to open it until the user approves it in Privacy & Security. Builds from `0.3.0` on are signed with a Developer ID. They still need to be notarized before release.

## What It Does

- Has two interfaces. **Simple** is a single page with the scan buttons, your results and protection switches. **Advanced** adds a sidebar, scan engines, custom schedules, exclusions, YARA and diagnostics. Switch with View › Show Advanced Interface (⌥⌘A).
- Scans with a private, app-managed ClamAV engine (`clamd`) that keeps signatures loaded and uses every processor core. Files are opened by the app and handed to clamd by descriptor, so macOS privacy permissions stay with ClamAV Studio. Falls back to `clamscan` when clamd is not installed.
- Walks files the way macOS expects: it skips the signed system volume, other drives, Time Machine data and iCloud/File Provider placeholders (which would otherwise be downloaded), and it reports exactly what could not be read and why.
- Scans what you drop onto the window or Dock icon, or choose from Finder's Services menu ("Scan with ClamAV Studio").
- Optionally checks new downloads as soon as they finish, offers to scan connected drives, and runs daily or weekly schedules in the background, pausing on low battery.
- Guides first-time setup when ClamAV is missing, or definitions are empty. ClamAV itself comes from Homebrew or MacPorts.
- Detects common Homebrew, MacPorts, and system paths for `clamscan`, `clamd`, `freshclam`, YARA, and ClamAV definitions.
- Runs YARA scans with your own rules (Advanced only).
- Explains each detection in plain words, and can look it up on VirusTotal in your browser. Only the file's SHA-256 is sent, and only when you click.
- Can also report unwanted apps such as adware. This is off by default.
- Lists what opens by itself on your Mac and who signed it.
- Continues a Full Scan that was stopped, skipping files that haven't changed.
- Shows a tick in the menu bar when nothing needs doing, a red cross for threats, and an orange alert for anything else that needs you.
- Can open at login and wait in the menu bar.
- Adds Start Quick Scan, Scan Files and Update Malware Definitions to the Shortcuts app.
- Keeps YARA and manual path overrides behind advanced/specialist controls.
- Updates ClamAV definitions through `freshclam` once a day, including before background scans, and shows their date in the menu bar.
- Shows live scan progress, cancellation, summaries, findings, coverage alerts, errors, and bounded command output.
- Distinguishes no threats, threats found, incomplete scans, and failed scans.
- Lets you choose the largest file to scan (400 MB, 1 GB or 2 GB), and whether to be warned about files over it.
- Sends native macOS notifications for scan start, completion, malware, failures, definition activity, and engine updates.
- Provides explicit checksum-verified quarantine, Restore As, and confirmed permanent deletion.
- Saves each scan report independently, migrates or clears history on request, and exports readable reports.
- Lets users quarantine a detection or ignore it, either once or always. Always ignoring is tied to the file's exact contents, so a changed file is reported again.
- Supports in-app schedules and optional user LaunchAgent schedules using the bundled CLI helper.
- Watches a folder you choose while the app is open, and remembers it between launches.
- Exports diagnostics for support: detected paths, readiness checks, recent activity, and recent command output.
- Checks GitHub Releases on launch, offers remind/skip choices, and verifies the selected ARM64 DMG before opening it.

## Safety Model

ClamAV Studio is intentionally conservative:

- It does not bundle ClamAV.
- It does not silently install ClamAV.
- It does not automatically quarantine or delete files.
- A scan with read errors is never shown as clean. Files that vanished, that macOS won't let it read, or that are over the size limit don't change the result by themselves, but they are counted and listed in its details. If nothing could be checked, or a file you chose was too large, the scan is shown as incomplete.
- It previews package-manager engine updates before running them.
- It hides research-focused YARA scanning unless advanced options are enabled.
- It stores security-scoped bookmarks only for user-approved paths needed by scans and schedules.
- It keeps quarantine files non-executable with private permissions and verifies their recorded SHA-256 digest before restore.
- It does not provide always-on or kernel-level real-time protection.

## Requirements

- macOS 13 or newer.
- Apple Command Line Tools or Xcode with Swift 5.9 or newer.
- ClamAV installed separately when scanning, usually with Homebrew:

```sh
brew install clamav
```

Homebrew may install ClamAV with `freshclam.conf.sample` but no active `freshclam.conf`. ClamAV Studio detects that first-run state and can update definitions with an app-generated updater config.

## First Run

The first-run assistant and Home screen check:

- scanner availability
- updater availability
- definition readiness
- scan target selection

The primary setup action runs the next recommended step, such as installing ClamAV through the detected package manager, updating definitions, or choosing a target. Notification permission is requested only when the user explicitly enables or tests notifications.

## Build

Run directly from SwiftPM:

```sh
swift build
swift run ClamAVStudio
```

In managed or sandboxed shells, SwiftPM may need sandboxing disabled and module caches redirected into the repo:

```sh
env CLANG_MODULE_CACHE_PATH="$PWD/.build/module-cache" \
  SWIFTPM_MODULECACHE="$PWD/.build/module-cache" \
  swift build --disable-sandbox
```

## Checks

Parser and command-generation coverage is available as a small executable check:

```sh
swift run ClamAVCoreChecks
```

With ClamAV installed, an end-to-end check starts a private clamd, scans an EICAR fixture through the fast engine and through `clamscan`, and stops the engine again:

```sh
CLAMAV_STUDIO_INTEGRATION=1 swift run ClamAVCoreChecks
```

The checks cover result classification, coverage alerts, definition freshness, bounded process output, cancellation, report retention/migration/permissions, scan arguments, always-ignored files, resumed scans, startup items, YARA validation and error handling, updater configuration, and engine commands.

## Package A Local App

Build the `.app` bundle:

```sh
SWIFTPM_DISABLE_SANDBOX=1 bash Scripts/build-app.sh
```

The bundle is written to:

```text
.build/app/ClamAV Studio.app
```

Override release metadata when needed:

```sh
BUNDLE_IDENTIFIER=io.github.nebyular.clamavstudio \
BUILD_NUMBER=3 \
SWIFTPM_DISABLE_SANDBOX=1 \
bash Scripts/build-app.sh
```

The marketing version is read from the `VERSION` file. Builds are Apple silicon (`arm64`) by default; set `ARCH` to override.

Configure GitHub Releases update checks at build time:

```sh
GITHUB_REPOSITORY=nebyular/ClamAV-Studio \
MARKETING_VERSION=0.2.0 \
BUILD_NUMBER=2 \
SWIFTPM_DISABLE_SANDBOX=1 \
bash Scripts/build-app.sh
```

The `GITHUB_REPOSITORY` value writes these bundle keys into the packaged app:

- `CSReleaseURL`: the human-facing GitHub Releases page.
- `CSLatestReleaseAPIURL`: the GitHub API endpoint for the latest release.

If `GITHUB_REPOSITORY` is not set, the build script tries to derive it from a GitHub `origin` remote and then falls back to `nebyular/ClamAV-Studio`. You can also set `APP_RELEASES_URL` and `APP_LATEST_RELEASE_API_URL` directly when hosting releases somewhere else.

On launch, the app checks the configured GitHub Releases feed in the background, with a six-hour throttle. It only opens an update window when a newer release is available; manual checks from Settings or the app menu always show the result.

When a compatible DMG asset is available, **Download & Verify**:

1. Downloads the ARM64 DMG into Downloads.
2. Verifies its exact byte size.
3. Verifies the SHA-256 digest supplied by GitHub.
4. Opens the verified DMG for the user.

The app does not silently replace itself. This keeps the update path understandable and works for ad-hoc releases without claiming notarized trust.

## Signing, DMG, And Release

Generate or refresh the app icon:

```sh
bash Scripts/generate-app-icon.sh
```

Ad-hoc sign a local build:

```sh
SIGN_IDENTITY=- bash Scripts/sign-app.sh
```

Build a local `.dmg`:

```sh
bash Scripts/build-dmg.sh
```

The DMG is written to `.build/dmg/ClamAV Studio.dmg` with a matching SHA-256 file.

Developer ID signing:

```sh
SIGN_IDENTITY="Developer ID Application: Example, Inc. (TEAMID)" bash Scripts/sign-app.sh
```

Notarize with a stored notarytool profile (create it once with `xcrun notarytool store-credentials`; the password is never passed on the command line):

```sh
KEYCHAIN_PROFILE=clamav-studio-notary bash Scripts/notarize-app.sh
```

Release order: `build-app.sh` → `sign-app.sh` → `notarize-app.sh` → `build-dmg.sh` (with `DMG_SIGN_IDENTITY`) → `DMG_PATH=… notarize-app.sh` to notarize and staple the DMG.

Verify a built app:

```sh
bash Scripts/verify-release.sh
```

`Scripts/sign-app.sh` uses the first Developer ID Application certificate in your keychain, or an ad-hoc signature if there isn't one. Other Macs only open the app without a warning once it is also notarized with `Scripts/notarize-app.sh`.

## Repository Layout

- `Sources/ClamAVCore`: ClamAV detection, the managed clamd engine and socket client, the macOS-aware file enumerator and scan presets, scanning, parsers, bounded command execution, report storage, updater, and YARA logic.
- `Sources/CClamdSocket`: small C helper for clamd's descriptor-passing protocol.
- `Sources/ClamAVStudio`: SwiftUI app, setup, updates, diagnostics, quarantine, Folder Watch, schedules, and notifications.
- `Sources/ClamAVStudioCLI`: bundled helper used by LaunchAgent schedules.
- `Checks/ClamAVCoreChecks`: lightweight executable checks for parser and command behavior.
- `Scripts`: build, icon, signing, notarization, verification, and DMG packaging scripts.
- `Packaging`: entitlements and release packaging inputs.
- `.github/workflows`: macOS build and behavior checks.
- `docs`: release checklist and macOS design notes.

## Design Direction

The app follows native macOS conventions:

- `NavigationSplitView` for the Advanced sidebar and `NavigationStack` for the single-page Simple interface.
- Standard toolbar and command menu actions.
- Grouped forms for settings and operational controls.
- SF Symbols for action and status glyphs.
- System materials for platform-consistent depth and future visual compatibility.
- Plain-language help beside technical controls.
- High-contrast status language for security outcomes.

## License

ClamAV Studio is released under the Apache License, Version 2.0. See `LICENSE` and `NOTICE`.

## Trademark

ClamAV is a trademark of Cisco Systems, Inc. ClamAV Studio is independent software and is not affiliated with, sponsored by, or endorsed by Cisco.
