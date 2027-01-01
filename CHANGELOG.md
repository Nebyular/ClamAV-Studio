# Changelog

Notable changes to ClamAV Studio are recorded here.

## 0.3.0 - 2027-01-02

### Added

- Simple and Advanced interfaces, chosen at first run and switchable from View › Show Advanced Interface (⌥⌘A) or Settings.
- Fast Engine: an app-managed clamd that keeps signatures loaded and scans with every core (about 5× faster than one-off clamscan in testing, and near-instant rescans). Files are passed to clamd by descriptor, so privacy permissions stay with the app. A watchdog stops the engine if the app quits or crashes.
- Quick Scan, Full Scan and Scan Folder… presets, Scan Downloads, recent targets, multi-select, drag and drop onto the window and Dock, and a Finder Services action.
- macOS-aware scanning: skips the signed system volume, other drives, Time Machine data and cloud-only placeholders; reports unreadable items with reasons and separates macOS-private data from folders the user can grant.
- Determinate progress with time remaining, a toolbar Scan button that becomes Stop, and progress in the menu bar.
- Automatic checks of new downloads, Folder Watch that scans only changed files, and a prompt to scan connected drives.
- Daily and weekly schedules (including Quick and Full Scan schedules), editable schedules, and background agents that are refreshed when settings change.
- Exclusions editor, engine keep-alive setting, cloud-file and media-library options, pause on low battery or Low Power Mode.
- A setting for the largest file to scan (400 MB, 1 GB or 2 GB), with a short explanation in Settings and next to any file that was too large.
- Files over the size limit no longer turn a scan orange; they are listed in its details. A setting brings the warning back. A chosen file or a new download that is too large is always reported.
- Always Ignore, for files you trust. It's tied to the file's exact contents, so a changed file is reported again.
- A plain-words explanation for each detection, with an optional VirusTotal lookup that sends only the file's SHA-256.
- An option to look for unwanted apps such as adware and coin miners. Off by default.
- Startup Items: what opens by itself on this Mac, and who signed it.
- A stopped Full Scan can continue later, skipping files that haven't changed. This works for a week.
- Open at login, offered when you turn on something that only works while the app is open.
- Shortcuts actions: Start Quick Scan, Scan Files and Update Malware Definitions.
- Updates install themselves once you agree, then the app reopens. Only a newer version signed by the developer is accepted.
- An About window with the version and licence.
- Quarantine All, Restore to original location, cached integrity checks, History search, filters and per-report delete.

### Removed

- ClamAV Daemon mode, its setup steps, and the Balanced, Deep, Archives and Multiscan profiles. The Fast Engine replaces them. Old schedules move to it, and old reports still open.
- The This Mac section in Diagnostics.
- See All Releases, now that the app installs updates itself.

### Changed

- Exported diagnostics show your home folder as `~`, so they don't include your account name.
- App updates are checked at every launch and every 24 hours.
- The menu bar icon shows a tick when nothing needs doing, a red cross for threats, and an orange alert for anything else that needs you. Its menu starts with the same status.
- Folder Watch has its own folder, and remembers it and its switch between launches.
- Scans that run in the background update definitions first, at most once a day.
- Closing the window leaves the app running in the menu bar.
- Builds are signed with a Developer ID when one is in the keychain.
- Files that vanish before they are reached, and files macOS won't let the scan read, no longer count as problems. They are listed in the scan's details. A scan that was denied everything is still reported as incomplete.
- Threats are shown in red.
- Stop takes effect straight away, even in the middle of a large file.
- Folder Watch no longer says "No threats found" for files it could not fully check.
- A scan that ran to the end but had other read errors is reported as incomplete, never failed; result text is built from counts instead of raw scanner output.
- Simple and Advanced share one Home page with a single status. Simple has no sidebar; History and Quarantine open from Home.
- Home keeps showing a detected file until it is quarantined, ignored, removed or scanned clean, even after later clean scans of other files. Stopped scans no longer show a green tick.
- The Scan page only holds custom scans. Settings are regrouped, and the technical tabs appear only in Advanced.
- Rewrote labels, alerts and notifications in plainer language.
- New-download checks wait until a file stops changing, and skip unfinished browser downloads (`.crdownload`, `.part`, `.download`). Files without macOS's downloaded-from-the-internet mark are not checked.
- Detections are only accepted for absolute paths, so crafted file names cannot inject fake results.
- Scan Started notifications are off by default.
- Settings opens with SettingsLink/openSettings on macOS 14 and later.
- Restored files are marked as downloaded so Gatekeeper checks them again; the quarantine folder is excluded from Time Machine and Spotlight; symlinks are never quarantined.

### Fixed

- A `clamscan` run that failed to start could be shown as "No threats found". It is now reported as failed.
- Connecting a drive asks about scanning it even when notifications are off or were never allowed.
- New-download checks start again after the app is relaunched, instead of waiting forever for ClamAV.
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
