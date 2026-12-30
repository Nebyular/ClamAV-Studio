# Changelog

Notable changes to ClamAV Studio are recorded here.

## Unreleased (0.3.0)

### Added

- Simple and Advanced interfaces, chosen at first run and switchable from View › Show Advanced Interface (⌥⌘A) or Settings.
- Fast Engine: an app-managed clamd that keeps signatures loaded and scans with every core (about 5× faster than one-off clamscan in testing, and near-instant rescans). Files are passed to clamd by descriptor, so privacy permissions stay with the app. A watchdog stops the engine if the app quits or crashes.
- Quick Scan, Full Scan and Scan Folder… presets, Scan Downloads, recent targets, multi-select, drag and drop onto the window and Dock, and a Finder Services action.
- macOS-aware scanning: skips the signed system volume, other drives, Time Machine data and cloud-only placeholders; reports unreadable items with reasons and separates macOS-private data from folders the user can grant.
- Determinate progress with time remaining, a toolbar Scan button that becomes Stop, and progress in the menu bar.
- Downloads guard, Folder Watch that scans only changed files, and a prompt to scan connected drives.
- Daily and weekly schedules (including Quick and Full Scan schedules), editable schedules, and background agents that are refreshed when settings change.
- Exclusions editor, engine keep-alive setting, cloud-file and media-library options, pause on low battery or Low Power Mode.
- Quarantine All, Restore to original location, cached integrity checks, History search, filters and per-report delete.

### Changed

- A scan that ran to the end but could not read some items is reported as incomplete, never failed; result text is built from counts instead of raw scanner output.
- Detections are only accepted for absolute paths, so crafted file names cannot inject fake results.
- Scan Started notifications are off by default.
- Settings opens with SettingsLink/openSettings on macOS 14 and later.
- Restored files are marked as downloaded so Gatekeeper checks them again; the quarantine folder is excluded from Time Machine and Spotlight; symlinks are never quarantined.

### Fixed

- Errors in other actions no longer orphan a running scan, and environment refreshes no longer reset the state of a running scan.
- Stop now escalates to SIGKILL if a tool ignores SIGTERM, and stopped scans are saved.
- Quarantine integrity is no longer recomputed on every redraw.
- launchctl output can no longer deadlock the app; LaunchAgent status is read off the main thread.
- `Scripts/build-app.sh` works with macOS's bash 3.2; signing no longer uses `--deep`; notarization never takes a password on the command line.
- Schedules saved by newer development builds load instead of disappearing, and an unreadable schedules file is kept rather than overwritten.

## 0.2.0 - 2026-07-25

### Added

- Guided first-run setup with explicit notification and Full Disk Access choices.
- Truthful scan outcomes: no threats, threats found, incomplete, and failed.
- Coverage alerts for files ClamAV skipped because of size, depth, encryption, or scan errors.
- Definition freshness and last-update time in Home, Diagnostics, Scan, and the menu bar.
- Icon-only menu bar status with a red definition-freshness alert and last-updated time in its menu.
- Daily definition checks, daemon definition reloads, and event-specific notifications.
- Recursive Folder Watch with write settling and queued rescans.
- Checksum-verified quarantine storage, Restore As, and private file permissions.
- Per-report history storage with migration from the original monolithic history file.
- Confirmed Clear History that removes saved reports without touching quarantine.
- Report-level Ignore and Review Again actions that leave files in place and do not create scan exclusions.
- GitHub Release download selection and SHA-256/size verification before opening a DMG.
- Cached background-schedule status and explicit loaded, paused, and uninstalled states.

### Changed

- Reduced the sidebar to Home, Scan, History, Quarantine, and Automation.
- Moved Engine, Diagnostics, and Activity into a standard tabbed Settings window.
- Limited daemon mode to Standard and Multiscan because clamd owns its scan limits.
- Kept YARA entirely behind Advanced Options and validate rules before scanning.
- Bounded command output and persisted transcripts to keep long scans responsive.

### Fixed

- YARA errors can no longer be reported as malware detections.
- Quarantine actions immediately update the finding and quarantine views.
- Disabling or deleting a background schedule now unloads its LaunchAgent.
- Loaded LaunchAgent schedules no longer run a duplicate in-app scan.
- Scan cancellation handles the process-launch race and preserves accumulated results.

## 0.1.0

- Initial ClamAV Studio release.
