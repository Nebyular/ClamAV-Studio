# Release Checklist

## Automated Checks

- Run `swift build`.
- Run `swift run ClamAVCoreChecks`.
- Confirm GitHub Actions passes on `macos-15`.

## Local Package

- Set `BUNDLE_IDENTIFIER=io.github.nebyular.clamavstudio`, `MARKETING_VERSION=0.3.0`, and `BUILD_NUMBER=3`.
- Confirm update metadata points at `nebyular/ClamAV-Studio`.
- Run `bash Scripts/generate-app-icon.sh`.
- Run `SWIFTPM_DISABLE_SANDBOX=1 bash Scripts/build-app.sh`.
- Sign and notarize the app (see below), then run `bash Scripts/verify-release.sh`.
- Run `DMG_PATH="$PWD/.build/dmg/ClamAV-Studio-v0.3.0-arm64.dmg" bash Scripts/build-dmg.sh`.
- Confirm the DMG contains the app, Applications shortcut, and first-launch note.
- Record the DMG SHA-256 digest.
- Confirm `docs/releases/v0.3.0.md` lists the exact release asset name, byte size, and SHA-256 digest.

## Clean macOS VM

- Restore or clone a clean Parallels macOS VM snapshot.
- Install the packaged app in `/Applications`, not from the mounted DMG.
- Confirm the first-run assistant appears and remains understandable with no ClamAV installation.
- Install ClamAV through the guided flow and update definitions.
- Confirm the definition last-updated date and time appears in Home, Scan, Diagnostics, and the menu bar.
- Confirm first launch and each primary view in light and dark mode.
- Select a scan target and relaunch to verify security-scoped bookmark restoration.
- Run a clean ClamAV scan.
- Run an EICAR scan and verify finding, quarantine, checksum status, Restore As, and delete flows.
- Force a scan limit or error and confirm the result is Incomplete, never No threats found.
- Always ignore the EICAR file, scan again and confirm it isn't reported. Change the file and confirm it is.
- Stop a Full Scan, quit, reopen and continue it.
- Connect a USB drive with notifications on, then off, and confirm you're asked about scanning it both times.
- Turn on Open at Login, log out and in, and confirm the app waits in the menu bar without a window.
- Run each action in the Shortcuts app.
- Run a YARA scan with a known test rule.
- Select a malformed YARA rule and confirm scanning is blocked with an understandable error.
- Cancel a long scan and verify the UI returns to Ready.
- Confirm Folder Watch detects a nested change after writes settle and queues changes during a scan.
- Enable notifications deliberately and verify start, completion, malware, failure, and definition events.
- Confirm About shows the version, and that Read Apache License… opens the licence.
- Confirm launch update checks only show an alert when a newer GitHub Release exists.
- Confirm Settings can manually check GitHub Releases.
- Install an update from a test feed and confirm the app reopens as the new version. Confirm a bad digest and an ad-hoc signed app are both refused.
- Export a history report.
- Install, pause, resume, and uninstall one LaunchAgent schedule; verify `launchctl` state each time.
- Verify engine update preview shows the exact package-manager command before update.

## Sign And Notarize

- Sign with `bash Scripts/sign-app.sh`, which uses the Developer ID in your keychain.
- Notarize the app with `KEYCHAIN_PROFILE=... bash Scripts/notarize-app.sh`. Any notarytool profile for the same team works.
- Build the DMG with `DMG_SIGN_IDENTITY` set, then notarize and staple it with `DMG_PATH=... bash Scripts/notarize-app.sh`.
- Confirm `xcrun stapler validate ".build/app/ClamAV Studio.app"`.
- Confirm `spctl --assess --type execute` says "Notarized Developer ID".
- Confirm the downloaded DMG opens on the clean VM without a warning.
