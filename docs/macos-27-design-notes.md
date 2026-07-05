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

- Sidebar: high-level destinations only.
- Toolbar: refresh, choose target, scan.
- Settings: app configuration, not operational scan results.
- Activity: immutable operational log entries.
- Quarantine: explicit user-reviewed moves into app-controlled storage, with reveal and restore actions.
- History: persisted reports with export, findings, and quarantine handoff.
- Automation: user-visible watch mode and in-app schedules; no hidden launch agent.
- Diagnostics: scanner, daemon, YARA, storage, and state checks.
- Engine: package-manager detection, command preview, and explicit update execution.

## Security UX Rules

- A scan never deletes or moves files.
- A detected threat is presented with its signature and path before any quarantine action is available.
- ClamAV absence is a first-class app state, not an error dialog loop.
- Custom executable paths are allowed because Homebrew and source installs differ on macOS.
- Logs are local and selectable; the app does not transmit scan output.
- Real-time watch mode uses user-selected targets and app-local events rather than kernel extensions.
- Background schedules use explicit per-schedule LaunchAgents and a bundled CLI helper.
- Engine updates show the exact package-manager command before execution.
- Security-scoped bookmarks preserve user-selected scan/rules/database access across launches.

## Implementation Notes

- The app uses `NavigationSplitView`, `GroupBox`, `Form`, `Picker`, `Toggle`, standard `Button` styles, and SF Symbols.
- System `Material` backgrounds are used sparingly for hierarchy.
- Text is single-line or bounded in dense rows to avoid overlap at narrow widths.
- The layout keeps a minimum window size because this is an operational desktop utility.
- `MenuBarExtra` provides quick access without replacing the normal window experience.
- The app icon is generated from a reproducible vector-like Swift drawing pipeline into a proper iconset/ICNS asset.
