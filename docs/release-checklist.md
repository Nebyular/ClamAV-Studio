# Release Checklist

## Local Build

- Run `bash Scripts/generate-app-icon.sh`.
- Run `SWIFTPM_DISABLE_SANDBOX=1 bash Scripts/build-app.sh`.
- Run `SIGN_IDENTITY=- bash Scripts/sign-app.sh` for local ad-hoc validation.
- Run `bash Scripts/verify-release.sh`.
- Run `bash Scripts/build-dmg.sh` and confirm `.build/dmg/ClamAV Studio.dmg` opens.

## Developer ID Release

- Set `BUNDLE_IDENTIFIER=io.github.nebyular.clamavstudio`, `MARKETING_VERSION=0.1.0`, and `BUILD_NUMBER`.
- Confirm update metadata points at `nebyular/ClamAV-Studio`.
- Build the app bundle.
- Sign with `SIGN_IDENTITY="Developer ID Application: ..."`.
- Submit with `KEYCHAIN_PROFILE=... bash Scripts/notarize-app.sh`.
- Confirm `xcrun stapler validate ".build/app/ClamAV Studio.app"`.

## Soon: DMG Release

- Ship a polished `.dmg` release artifact with `ClamAV Studio.app`, an Applications shortcut, and a small first-launch note pointing users to Setup.
- Keep `.zip` builds for GitHub releases and technical users.
- Avoid a `.pkg` installer unless the app later needs privileged install steps.

## Runtime QA

- Confirm first launch in light and dark mode.
- Select a scan target and relaunch to verify security-scoped bookmark restoration.
- Run a clean ClamAV scan.
- Run an EICAR scan and verify finding, quarantine, reveal, restore, and delete flows.
- Run a YARA scan with a known test rule.
- Cancel a long scan and verify the UI returns to Ready.
- Confirm About shows `ClamAV Studio GUI Developed by Jack Ford Copyright 2026`.
- Confirm launch update checks only show an alert when a newer GitHub Release exists.
- Confirm Settings can manually check GitHub Releases and opens the latest release page.
- Export a history report.
- Install and uninstall one LaunchAgent schedule.
- Verify engine update preview shows the exact package-manager command before update.
