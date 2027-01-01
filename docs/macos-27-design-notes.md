# macOS 27 Design Notes

This project treats macOS 27 compliance as a platform-behavior goal, not a skin.

## Principles

- Use native SwiftUI/AppKit controls first.
- Let the system own glass, vibrancy, contrast, focus rings, keyboard behavior, and accessibility variants.
- Keep the security workflow calm, legible, and explicit.
- Avoid decorative glass overlays that fight Reduce Transparency or Increase Contrast.
- Preserve content/control hierarchy: status and findings are content; toolbar buttons and segmented controls are actions.
- Prefer standard symbols and labels over custom iconography until a full app icon system exists.

## App Structure

- Sidebar: Home, Scan, History, Quarantine, Automation and Startup Items only.
- Toolbar: refresh, choose target, scan.
- Settings: General, Engine, Diagnostics, and Activity tabs.
- Activity: immutable operational log entries in Settings.
- Quarantine: explicit user-reviewed moves into private app-controlled storage, with checksum verification and Restore As.
- History: persisted reports with export, finding review state, quarantine handoff, and confirmed clearing.
- Automation: honest Folder Watch and explicit in-app/background schedules.
- Diagnostics: scanner, YARA, storage, permissions and notifications.
- Engine: package-manager detection, command preview, and explicit update execution in Settings.

## Security UX Rules

- A scan never deletes or moves files.
- A detected threat is presented with its signature and path before any quarantine action is available.
- Ignoring a finding once marks only that saved result. Always ignoring it is tied to the file's SHA-256, so a changed file is detected again. The file stays in place either way.
- ClamAV absence is a first-class app state, not an error dialog loop.
- Custom executable paths are allowed because Homebrew and source installs differ on macOS.
- Logs are local and selectable; the app does not transmit scan output.
- Folder Watch uses user-selected targets and app-local events while the app is open; it is not described as real-time protection.
- Background schedules use explicit per-schedule LaunchAgents and a bundled CLI helper.
- Engine updates show the exact package-manager command before execution.
- Security-scoped bookmarks preserve user-selected scan/rules/database access across launches.
- A successful command with coverage alerts is shown as Incomplete, not clean.
- YARA rules are validated before scanning and YARA errors are never detections.
- Quarantine storage is private, non-executable, and checksum-verified before restore.

## Implementation Notes

- The app uses `NavigationSplitView`, `GroupBox`, `Form`, `Picker`, `Toggle`, standard `Button` styles, and SF Symbols.
- System `Material` backgrounds are used sparingly for hierarchy.
- Text is single-line or bounded in dense rows to avoid overlap at narrow widths.
- The layout keeps a minimum window size because this is an operational desktop utility.
- `MenuBarExtra` provides quick access without replacing the normal window experience.
- The app icon is generated from a reproducible vector-like Swift drawing pipeline into a proper iconset/ICNS asset.
