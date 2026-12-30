# Scan Buttons and Scan Behaviour: macOS Optimisation Plan (Dec 2026)

## 1. How scanning works today

### Entry points
Every one of these except the last two scans **the single remembered target** (`model.scanTarget`):

| Entry point | Where | Notes |
|---|---|---|
| Toolbar ▶ "Scan" | [RootView.swift:46](../Sources/ClamAVStudio/Views/RootView.swift:46) | Play icon. There is no Stop in the toolbar during a scan; the button just greys out. |
| Toolbar 📁+ "Target" | [RootView.swift:38](../Sources/ClamAVStudio/Views/RootView.swift:38) | Opens a single-selection picker. |
| Scan menu: Start ⌘R / Cancel ⌘. / Choose | [ClamAVStudioApp.swift:55-70](../Sources/ClamAVStudio/ClamAVStudioApp.swift:55) | |
| Menu-bar extra: Choose / Start / Cancel | [ClamAVStudioApp.swift:158-171](../Sources/ClamAVStudio/ClamAVStudioApp.swift:158) | "Start Scan" doesn't say *what* it will scan. |
| Scan page: Start Scan / Cancel | [ScanView.swift:123-137](../Sources/ClamAVStudio/Views/ScanView.swift:123) | Sits mid-page, so progress renders below the fold (G4). |
| Setup assistant: Choose target | SetupAssistantView.swift:231 | |
| Automation → schedule "Run" | AutomationView.swift:81 | Uses the schedule's own target. |
| Folder Watch | AppModel.swift:2538 | Rescans the **whole** watched root (review H3). |

### What happens when you press Start
- **Mode:** the default is **ClamAV mode (`clamscan`)**, labelled "Recommended default". Every scan starts a fresh `clamscan`, which loads the full signature database.
- **Output:** the GUI always passes `--verbose`, so every file produces a line, and each line becomes a separate main-thread update.
- **Progress:** it's *indeterminate* in ClamAV mode. A file count is only done for daemon scans, and that count skips hidden files, which `clamscan` doesn't skip, so the estimate drifts.
- **What gets scanned:**
  - There are no exclusions.
  - `--cross-fs` stays at the default (`yes`), so a scan of `/` walks into `/Volumes`, network mounts and Time Machine.
  - Nothing special is done about iCloud or File Provider placeholder files.
- **Process handling:**
  - No QoS or priority is set.
  - No sleep assertion is taken.
  - Nothing reacts to battery, Low Power Mode or thermal state.
  - Scheduled and Folder Watch scans run at the same priority as a scan the user is waiting on.
- **Notifications:** a "Scan Started" notification fires for every scan, including Folder Watch cycles.

## 2. Measurements

Taken in the Parallels macOS 26.5 VM (4 vCPU, 4 GB RAM), with ClamAV 1.5.3 and 3.6 M signatures.

**Target:** `~/ClamAV-Studio-Test/.build`, which is 551 MB in 2,952 files.

| Method | Wall time | Notes |
|---|---|---|
| `clamscan`, 1 tiny file | **8.2 s** | Pure signature-load cost, paid on *every* scan. Peak RSS was **1.0 GB**. |
| `clamscan -r` on the target (today's default) | **38.1 s** | 1.09 GB RSS. Single-threaded. |
| `clamdscan --fdpass`, 1 tiny file | **0.05 s** | Signatures are already loaded in the running clamd. |
| `clamdscan --fdpass` on the target (single stream) | **30.8–32.3 s** | |
| `clamdscan --fdpass --multiscan` on the target | **7.5–7.6 s** | **About 5× faster than today's default.** Uses all cores. |
| Same as above, repeated with no changes | **0.54 s** | clamd caches files it has already found clean, so unchanged files are skipped. |

The cache was cleared with `clamdscan --reload` before each daemon run, and each daemon number was taken twice.

**Takeaway:** the slowest path is the *recommended default*. On a typical 8–12-core Apple silicon Mac, the gap between `clamscan` and a warm, multi-threaded clamd will be larger still. Folder Watch and repeated scans gain the most, because clamd's cache turns rescans of unchanged files into near no-ops.

## 3. Recommendations

### A. Engine: make the fast path the default (biggest win)

1. **Run an app-managed clamd automatically.**
   - Ship a per-user LaunchAgent plist in the bundle (`Contents/Library/LaunchAgents/…clamd.plist`), registered with `SMAppService.agent(plistName:)`. This needs no root and appears properly in System Settings → Login Items.
   - It runs Homebrew's or MacPorts' `clamd` with an **app-owned config and socket** in `~/Library/Application Support/ClamAV Studio/clamd/`. This replaces today's `$TMPDIR` socket and its hand-written edit of `/opt/homebrew/etc/clamav/clamd.conf`.
   - Signatures load once; scans start instantly.
2. **Default to `--multiscan --fdpass`.** Hide "ClamAV vs Daemon" from Simple mode; the app just picks the engine.
3. **Keep `clamscan` as the fallback.** Use it when clamd can't start, and for one-off file scans if the user disables the background engine.
4. **Handle memory.** clamd holds about 1 GB resident. Offer "Keep the scanning engine ready: Always / While ClamAV Studio is open / Only during scans", defaulting to *while open*. When the app quits or has been idle for N minutes, stop the agent.
5. **Keep definitions in sync.** After a `freshclam` update, send `RELOAD` to the app's own socket. That plumbing already exists in `reloadDaemonDefinitions`.
6. **Longer term: talk to clamd's socket directly** (`zMULTISCAN` / `zINSTREAM` / `zVERSION`) instead of running `clamdscan`. This gives structured per-file results with no stdout parsing, which removes the newline-injection and "Virus(es) detected ERROR" problems. It also gives real progress, and makes per-file Folder Watch cheap.

### B. What to scan: macOS-aware targets and exclusions

7. **Scan presets** instead of one remembered target. These map directly onto the Simple-mode buttons.

   **Quick Scan** (about a minute) scans:
   - `~/Downloads`, `~/Desktop`, `~/Documents`.
   - `~/Library/Mail Downloads` and the Mail attachment caches.
   - `~/Library/LaunchAgents`, `/Library/LaunchAgents`, `/Library/LaunchDaemons`.
   - `~/Library/Application Support/*/` executables.
   - Login Items (via `SMAppService` / BTM).
   - Browser extension folders.
   - `/Applications` (non-Apple apps only).
   - `/tmp` and `/private/var/folders/*/T`.

   **Full Scan** covers the home folder, plus `/Applications` and `/Library` with Full Disk Access, using the default exclusions below.

   **Scan a Folder…** works as today, but allows multiple selection.
8. **Default exclusions** (visible and editable in Advanced mode):
   - **Skip:**
     - `/System` and `/usr` (except `/usr/local`), `/bin`, `/sbin`. These are on the signed, read-only system volume.
     - `/dev`, `/private/var/vm` (swap), `/Volumes`.
     - Time Machine snapshots and `.MobileBackups`.
     - `~/Library/Caches/com.apple.*` and `.Spotlight-V100`.
     - The app's own `Application Support/ClamAV Studio` folder (this also prevents the Folder Watch loop).
     - `.Trash`. Optionally scan it, since malware often lands there.
   - **Large libraries:** offer `~/Pictures/Photos Library.photoslibrary` and `~/Music` as an "include large media libraries" toggle, off by default.
   - **Don't cross onto other drives:** pass `--cross-fs=no` for Full Scans. External drives get their own prompt when mounted (see E).
9. **Don't download iCloud or cloud files.**
   - Placeholder files (*dataless*: iCloud Drive "Optimise Mac Storage", Dropbox, OneDrive, Google Drive) are downloaded on demand when ClamAV reads them. A Full Scan could pull gigabytes.
   - The app should walk the tree itself, skip files with `SF_DATALESS` in `st_flags` (or `URLResourceValues.ubiquitousItemDownloadingStatus != .current`), and pass the remaining list via `--file-list` (clamscan) or `MULTISCAN` per directory.
   - Report skipped files as "142 cloud-only files not downloaded".
10. **Prioritise risky files.**
    - In Quick Scan and Folder Watch, scan first the files with the `com.apple.quarantine` xattr (downloaded via browsers, Mail or AirDrop) and executables (Mach-O magic, `.app`, `.pkg`, `.dmg`, scripts).
    - A "Downloaded in the last 30 days" quick filter is cheap and catches most real threats.
11. **Ask for privacy access in a controlled way.**
    - Scanning `~` triggers a separate macOS privacy prompt for Desktop, Documents, Downloads, removable volumes and so on, each attributed to ClamAV Studio, and possibly in the middle of a scan.
    - Before the first Quick or Full Scan, show one explainer ("macOS will ask to let ClamAV Studio read these folders"), or point the user to Full Disk Access.
    - Show denied folders as "Couldn't read: Documents (permission)", not as errors.

### C. How it runs: be a good macOS citizen

12. **Set QoS on the `Process`:**
    - `qualityOfService = .userInitiated` for manual scans.
    - `.utility` for scheduled scans and Folder Watch.
    - `.background` when on battery.
    - For clamd, the LaunchAgent uses `ProcessType = Adaptive` and `LowPriorityIO` for background work.
13. **Manage power:**
    - During manual scans, hold a `ProcessInfo.beginActivity(options: [.userInitiated, .idleSystemSleepDisabled])` so a long scan isn't cut off by sleep, and end it when the scan finishes.
    - Scheduled scans don't hold this assertion.
    - Defer scheduled and Folder Watch scans when `ProcessInfo.isLowPowerModeEnabled` is true, the Mac is on battery below 20%, or `thermalState >= .serious`. Show a "Paused: on battery" status.
    - Use `NSBackgroundActivityScheduler` (or `StartCalendarInterval` plus "run when idle") for in-app schedules instead of a 30-second polling `Timer`. That lets macOS group the work with other background tasks.
14. **Make progress determinate.**
    - The same enumeration used in item 9 produces the file list, so progress becomes "1,204 of 2,952 files", with an estimated time remaining based on bytes per second.
    - This applies in every mode, not just daemon mode.
    - Drop `--verbose` once the socket client (item 6) lands. Until then, throttle UI updates to about 10 per second.
15. **Resume and stop:**
    - Stop means stop: send SIGTERM, escalate to SIGKILL after 3 s, and save a "Cancelled after N files" report.
    - For Full Scans, keep a checkpoint of the files already done, so "Resume" continues after a restart.

### D. The buttons themselves

16. **Toolbar:**
    - Replace the ▶ play glyph, which reads as media playback, with a labelled **Scan** button using the `magnifyingglass` or `shield.lefthalf.filled` icon.
    - Make it a **split button** (a `Menu` with a primary action): click to run Quick Scan, or open the menu for "Scan Downloads", "Full Scan", "Scan Folder…" and recent targets.
    - While a scan runs, the same toolbar slot becomes **Stop** (⌘.) with a small progress ring, so the user never has to hunt for Cancel.
17. **Scan menu:** add Quick Scan (⌘1), Full Scan (⌘2), Scan Folder… (⌘O), Scan Downloads, and an Open Recent-style "Recent Targets" submenu. Keep Stop (⌘.).
18. **Menu-bar extra:** show *what* will be scanned ("Quick Scan", "Scan CS-Fixtures") and live progress ("Scanning… 42%") in the menu while a scan runs. The icon gets a subtle activity badge.
19. **Explain disabled states:** when a scan can't start, the button's tooltip and an inline hint should say why: no target, definitions missing, daemon not ready, or busy updating.
20. **Drag and drop:**
    - Accept files and folders dropped onto the main window (`.dropDestination(for: URL.self)`), onto the Dock icon (`application(_:open:)` plus `CFBundleDocumentTypes` with the `public.item` role Viewer), and onto the menu-bar extra.
    - A drop starts a scan of exactly what was dropped, without changing the remembered target.
21. **Finder integration:** add a **Services / Quick Action**, "Scan with ClamAV Studio", via `NSServices` in Info.plist plus a services provider. Later, add a Finder Sync or Share extension, and an App Intent, "Scan Files with ClamAV Studio", for Shortcuts.
22. **Multiple targets:** set `allowsMultipleSelection = true`. Both `clamscan` and `clamdscan` accept several paths, or the app passes `--file-list`.
23. **Turn off the "Scan Started" notification by default.** Keep completion, threat and failure notifications. If the window is frontmost, update the UI only and send no notification.

### E. Event-driven scans (macOS-native "near real-time")

24. **Downloads guard:**
    - Watch `~/Downloads`, `~/Desktop` and `~/Library/Mail Downloads` with FSEvents.
    - Scan only new or changed files that carry the `com.apple.quarantine` xattr, once they've settled (no size change for 2 s).
    - Use clamd. With a warm engine this costs milliseconds per file.
25. **External drives:** on a `NSWorkspace.didMountNotification` for a removable volume, notify "Scan 'USB Drive'?" with Scan and Ignore actions. Never scan automatically.
26. **Folder Watch rewrite:** per-path scans via clamd, deduplicated over a 2 s settle window, ignoring removal events and the app's own folders. This fixes H3.

## 4. Suggested order

| Step | Change | Effort | Impact |
|---|---|---|---|
| 1 | QoS, sleep assertion, SIGKILL escalation, notification defaults (items 12, 13a, 15a, 23) | S | Medium |
| 2 | Toolbar Scan/Stop morph, why-disabled hints, multi-select, window and Dock drag-and-drop (16, 19, 20, 22) | S–M | High (UX) |
| 3 | App-managed clamd via SMAppService, multiscan default, clamscan fallback (1–5) | M | **Very high (about 5× speed, instant start)** |
| 4 | Scan presets plus default exclusions, `--cross-fs=no`, dataless skip via `--file-list`, determinate progress (7–9, 14) | M | High |
| 5 | Downloads guard, Folder Watch rewrite, external-drive prompt (24–26) | M | High |
| 6 | Services / Quick Action, Shortcuts App Intent (21) | S–M | Medium |
| 7 | clamd socket client replacing `clamdscan` stdout parsing (6) | L | High (correctness and progress) |

Steps 3 and 4 also provide the Simple mode's three buttons (Quick / Folder / Full) from `docs/gui-test-2026-12.md`. Doing them before the Simple UI means that UI ships already fast.
