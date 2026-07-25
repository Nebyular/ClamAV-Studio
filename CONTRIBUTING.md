# Contributing

ClamAV Studio is a native SwiftUI macOS security utility. Changes should favor
truthful status, understandable wording, and standard macOS behavior over
feature count.

## Development

Requirements:

- macOS 13 or newer
- Swift 5.9 or newer
- ClamAV for end-to-end scan testing

Build and run the behavior checks:

```sh
swift build
swift run ClamAVCoreChecks
```

Build the application bundle:

```sh
SWIFTPM_DISABLE_SANDBOX=1 bash Scripts/build-app.sh
```

## Expectations

- Keep normal ClamAV scanning usable without advanced settings.
- Never label an incomplete or failed scan as clean.
- Keep YARA, raw paths, and specialist controls behind Advanced Options.
- Do not move, restore, or delete a file without an explicit user action.
- Add a focused behavior check for parser, command, persistence, or outcome changes.
- Test user-facing work in a clean macOS environment when practical.
- Do not add telemetry or transmit scan targets, findings, or transcripts.

Before proposing a release, follow `docs/release-checklist.md`.
