# Changelog

Notable changes to ClamAV Studio are recorded here.

## Unreleased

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
