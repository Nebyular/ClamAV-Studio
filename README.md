<p align="center">
  <img src="docs/images/icon.png" alt="ClamAV Studio icon" width="128">
</p>

<h1 align="center">ClamAV Studio</h1>

<p align="center">A Mac app for finding malware with ClamAV, without using Terminal.</p>

<p align="center">
  <img src="docs/images/home.png" alt="The Home page after a Quick Scan that found no threats" width="720">
</p>

ClamAV Studio puts a native Mac interface on [ClamAV](https://www.clamav.net), the open-source malware scanner. It helps you install ClamAV through Homebrew or MacPorts, keeps its malware definitions up to date, and explains what a scan found.

It scans when you ask, on a schedule, or when a download finishes. It doesn't watch every file as it opens, so it isn't a real-time antivirus.

## Install

Download the disk image from the [latest release](https://github.com/Nebyular/ClamAV-Studio/releases/latest) and drag ClamAV Studio to Applications. The first time you open it, an assistant helps you install ClamAV.

If macOS blocks the app, the release was made before builds were notarized by Apple. You can approve it in System Settings › Privacy & Security. [CHANGELOG.md](CHANGELOG.md) lists what has changed in each release.

## Features

### Scanning

- **Quick Scan** checks the places malware usually lands, and **Full Scan** covers your home folder, apps and shared folders. You can also pick files and folders, drop them on the window or Dock icon, or use Scan with ClamAV Studio in Finder's Services menu.
- The Fast Engine keeps ClamAV loaded between scans and uses every processor core. In testing it was about five times faster than running `clamscan`.
- If you stop a Full Scan, you can continue it later. Files that haven't changed are skipped.
- Scans leave out the signed system volume, other drives, Time Machine backups and files that are only in iCloud, which macOS would otherwise have to download.
- You can choose the largest file to scan (400 MB, 1 GB or 2 GB), leave out folders, and look for unwanted apps such as adware. Looking for unwanted apps is off by default.

### When something is found

<p align="center">
  <img src="docs/images/threat.png" alt="A detected test file with Ignore and Quarantine buttons" width="720">
</p>

- Each detection comes with a plain explanation. You can look it up on VirusTotal, which opens in your browser and gets only the file's SHA-256.
- **Quarantine** moves the file somewhere it can't run. You can restore it later, and its checksum is verified first.
- **Ignore** works once or always. Always ignoring applies to the file's exact contents, so you'll hear about it again if the file changes.
- Nothing is quarantined or deleted until you choose it.

### Automatic checks

<p align="center">
  <img src="docs/images/automation.png" alt="The Automation page in the Advanced interface" width="720">
</p>

- Check new downloads once they finish, or watch a folder you choose.
- Get asked about scanning a USB drive when you connect it.
- Run daily or weekly scans, even when the app is closed. Scheduled scans can wait if the battery is low.
- Update malware definitions every day.
- See which programs start by themselves on your Mac, and who signed them.
- Use Start Quick Scan, Scan Files and Update Malware Definitions in the Shortcuts app.

### In the menu bar

<img src="docs/images/menu-bar.png" alt="The ClamAV Studio menu, with its status at the top" width="300" align="right">

The icon shows how things stand:

- A tick means nothing needs your attention.
- A red cross means a threat was found.
- An orange alert means something else needs you, such as old definitions.

Closing the window leaves the app running here. It can also open at login and wait in the menu bar.

<br clear="right">

### Simple and Advanced

**Simple** is one page with the scan buttons, your results and a few switches. **Advanced** adds a sidebar with exclusions, custom schedules, scan engine choices, diagnostics and [YARA](https://virustotal.github.io/yara/) scans with your own rules. Switch in View › Show Advanced Interface (⌥⌘A).

### App updates

The app looks for a new version each time it opens, and every 24 hours while it stays open. If you agree to install it, the app updates itself and reopens.

## Safety

- ClamAV isn't included. The app shows you the install command before running it, and the exact package manager command before updating the engine.
- A scan that hit read errors is never shown as clean. Files that disappeared, that macOS won't let the app read, or that are over the size limit don't change the result, but the scan's details list them. If nothing could be checked, or a file you picked was too large, the scan is shown as incomplete.
- App updates are installed only if they're newer and signed by this project's developer.

## Requirements

- macOS 13 or newer, on a Mac with Apple silicon.
- ClamAV, which the app can install for you through Homebrew or MacPorts. To do it yourself:

```sh
brew install clamav
```

Homebrew doesn't create a `freshclam.conf`, which ClamAV needs for updating definitions. ClamAV Studio makes its own, so you don't have to.

The first time you open the app, an assistant checks for ClamAV and its definitions and offers the next step. Notification permission is only requested when a feature needs it.

## Build

You need Xcode or the Apple Command Line Tools, with Swift 5.9 or newer. To run it directly:

```sh
swift build
swift run ClamAVStudio
```

If SwiftPM can't run its own sandbox, turn it off and keep the module caches in the repo:

```sh
env CLANG_MODULE_CACHE_PATH="$PWD/.build/module-cache" \
  SWIFTPM_MODULECACHE="$PWD/.build/module-cache" \
  swift build --disable-sandbox
```

## Checks

The checks are a small program:

```sh
swift run ClamAVCoreChecks
```

With ClamAV installed, an end-to-end check starts a private clamd, scans an EICAR fixture through the fast engine and through `clamscan`, and stops the engine again:

```sh
CLAMAV_STUDIO_INTEGRATION=1 swift run ClamAVCoreChecks
```

The checks cover result classification, coverage alerts, definition freshness, bounded process output, cancellation, report retention/migration/permissions, scan arguments, always-ignored files, resumed scans, startup items, app updates, YARA validation and error handling, updater configuration, and engine commands.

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
SWIFTPM_DISABLE_SANDBOX=1 \
bash Scripts/build-app.sh
```

The `GITHUB_REPOSITORY` value writes this bundle key into the packaged app:

- `CSLatestReleaseAPIURL`: the GitHub API endpoint for the latest release.

If `GITHUB_REPOSITORY` is not set, the build script tries to derive it from a GitHub `origin` remote and then falls back to `nebyular/ClamAV-Studio`. You can also set `APP_LATEST_RELEASE_API_URL` directly when hosting releases somewhere else.

When someone agrees to an update, the app:

1. Downloads the ARM64 DMG and checks its size and the SHA-256 digest supplied by GitHub.
2. Copies the app out of it and checks that it is signed with this project's Developer ID, has the same bundle identifier and is the newer version GitHub listed.
3. Waits for any running scan to finish, replaces the installed app and reopens it. If the swap fails, the old app is put back.

A release must therefore be signed with the Developer ID in `AppUpdateInstaller.developerTeam`. Forks that publish their own updates need to change it. Older releases without this updater need the new DMG installed by hand once.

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

Notarize with a stored notarytool profile (create it once with `xcrun notarytool store-credentials`; one profile works for every app from the same team):

```sh
KEYCHAIN_PROFILE=your-profile bash Scripts/notarize-app.sh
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

## License

ClamAV Studio is released under the Apache License, Version 2.0. See `LICENSE` and `NOTICE`.

## Trademark

ClamAV is a trademark of Cisco Systems, Inc. ClamAV Studio is independent software and is not affiliated with, sponsored by, or endorsed by Cisco.
