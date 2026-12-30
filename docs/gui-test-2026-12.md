# ClamAV Studio: GUI Test Session and Simple/Advanced UI Proposal (Dec 2026)

**Environment**

- **VM:** Parallels "macOS" VM, macOS 26.5.2 (25F84), Apple silicon, user `test`.
- **ClamAV:** 1.5.3 from Homebrew. Definitions were current on 5 Dec 2026.
- **Build:** commit `28badc4`, built on the host with `Scripts/build-app.sh`, ad-hoc signed, copied to `/Applications` in the VM. The hash matched the host build and `codesign --verify` passed.

**Fixtures** in `/Users/test/CS-Fixtures`:

- 2 × EICAR test files: one at the top level, one in `sub/`.
- 2 clean text files.
- `locked/`: a folder set to `chmod 000`.

## What was tested

| Area | Result |
|---|---|
| Launch, Home, setup assistant | ✅ Renders. Setup shows "4 of 4 complete". |
| Choose target (NSOpenPanel) | ✅ |
| ClamAV scan of fixtures | ✅ Both EICAR files found. 4 files scanned, 1 error (the locked folder), 8.3 s. |
| Quarantine from scan results | ✅ Confirmation dialog appears, then the row immediately shows "Quarantined" and "Moved to quarantine". |
| History | ✅ Lists reports with export, ignore and quarantine actions. |
| Quarantine list | ✅ Items show "Verified" with size and SHA-256. |
| Automation | ✅ Lists the existing in-app schedule and the Folder Watch toggle. |
| Settings window | ⚠️ Did not open from the app menu or the menu-bar extra (see G3). |
| Mid-scan controls | ⚠️ Mode and Profile stay clickable while a scan runs. |

## Confirmed with real data

**G1. A completed scan is labelled "Latest scan failed", alongside alarming text** (code review H1).

- **What happened:** a saved "Quick Scan" of `/Users/test` checked 178 files, hit 2 errors and 1 size-limit alert, and `clamscan` exited with code 2.
- **What the user sees:**
  - Home shows a large **"Latest scan failed"** banner.
  - The banner's detail line is `…/SpeechModelCache/933bae88.bnnsir: Virus(es) detected ERROR`. That line is ClamAV reporting a *size-limit heuristic* on a temporary file, but the user reads "Virus(es) detected" inside a failure message.
- **The rest of the UI contradicts the banner:**
  - Home's "Protection Details" says *"178 file(s) checked; 2 error(s) and 1 limit/encryption alert(s)"*.
  - "Latest Findings" shows a **green check-shield, "No Malware Findings"** (code review H5).
- **Fixes:**
  - Classify exit code 2 with a summary as **Incomplete**.
  - Never take the headline from a raw transcript line; build it from the summary instead, e.g. "178 files checked · 1 file was too large to scan · 2 couldn't be read".
  - Use a neutral icon for findings when the outcome isn't clean.

**G2. Coverage errors are hidden whenever threats are found.**
The fixture scan shows "Threats found" with an Errors count of 1. Nothing tells the user that the `locked/` folder wasn't scanned, or why. When threats are found *and* coverage is incomplete, show both.

**G3. Settings doesn't open (likely bug; needs a manual ⌘, check).**

- **Symptom:** neither *ClamAV Studio → Settings…* nor the menu-bar extra's *Settings…* produced a window. I confirmed this by listing the app's windows from inside the guest: only the main window existed.
- **Likely cause:** the menu-bar extra and the notification route call `NSApp.sendAction(Selector(("showSettingsWindow:")))`. Since macOS 14 that is a no-op for SwiftUI `Settings` scenes; Apple requires `SettingsLink` or `@Environment(\.openSettings)`.
- **Caveat:** my clicks reach the guest only as raw clicks, so the app-menu failure may be my input rather than the app.
- **Next step:** check with ⌘, by hand. If confirmed, switch to `openSettings` (macOS 14+), with an activation fallback for 13.

**G4. Live progress is off-screen when you start a scan.**
On the 1266×800 VM display, Start Scan sits mid-page, and Live Progress and Results render below the fold. You click Start, and visually nothing happens unless you scroll. Either scroll to progress automatically, or make progress a pinned header or sheet.

**G5. Scan results aren't tied to the current target.**
After switching the target to CS-Fixtures, the Results section still showed "Scan failed" for `/Users/test`, without saying which target it belonged to. Label results with their target and time, or clear them when the target changes.

**G6. Scan options stay live during a scan.**
Mode (ClamAV / Daemon) and Profile (Balanced / Deep / Archives) remain clickable while scanning; only Choose and Update Definitions are disabled. See code review finding #9.

## Other GUI observations

- **Home tiles:** 3 tiles in a row, then "Needs Attention" alone on a second row. "2 item(s) / 1 quarantined item(s)" doesn't explain what the second item is.
- **Home is long:** setup assistant, Full Disk Access, 4 tiles, protection details, findings and coverage alerts. Once setup is complete, the 4-row setup checklist still dominates the top of the page. Collapse it into a single "Setup complete ✓" line.
- **Jargon in user-facing text:**
  - The quarantine dialog says "checksum… made non-executable".
  - "Coverage", "limit/encryption alert", `clamscan` badges, "Heuristics.Limits.Exceeded.MaxFileSize".
  - These are fine for power users and confusing for everyone else.
- **Quarantine list:**
  - Leads with the *signature name* ("Eicar-Test-Signature") rather than the file name.
  - Offers only "Restore As…", with no one-click restore to the original location.
  - No multi-select or "Delete all".
  - The SHA-256 is truncated with no copy action.
- **No bulk actions on findings:** no "Quarantine all" button for multiple findings.
- **History:**
  - No search, no filter by outcome or target, no per-report delete.
  - Shows Ignore and Quarantine for old reports, duplicating Scan.
- **Automation:**
  - The interval stepper reads "Every 1,440 minute(s)".
  - It isn't clear whether the stepper applies to the existing schedule or the next one added. It applies to new ones, and existing schedules can't be edited.
  - The schedule row shows "ClamAV Daemon · Runs in-app only", mixing backend and agent state in one line.
  - The Folder Watch card is half-width and isolated.
- **Small displays:** the main window (920×672) nearly fills the 800-pt-tall VM display. Dense sections make the important parts scroll out of view.
- **Notifications:** none observed during the test. Permission was never requested in this VM profile, so notification behaviour is still untested.

---

## Proposal: Simple and Advanced modes

The app already has an `advancedOptionsEnabled` flag (AppModel.swift:191). Today it only gates YARA and some Diagnostics rows. The proposal is to promote it to a top-level **interface mode**, chosen at first run and switchable from Settings and the View menu.

### Simple mode (default, for end users)

**Navigation:** Home · Scan · Quarantine (only shown when it isn't empty). History and Automation are folded into Home.

**Home becomes a single status card plus three buttons:**

```
 ┌──────────────────────────────────────────────┐
 │  🛡  Your Mac looks clean                     │
 │  Last checked today at 4:55 pm · Definitions │
 │  up to date                                   │
 └──────────────────────────────────────────────┘
   [ Quick Scan ]   [ Scan a Folder… ]   [ Full Scan ]
   Automatic check: Daily at 2:00 am  (Change)
```

The status card uses one of four states, written in plain language:

- **Clean:** "Your Mac looks clean".
- **Threats:** "2 threats need your attention" → [Review].
- **Incomplete:** "Scan finished, but 3 items couldn't be checked" → [Why?].
- **Problem:** "Couldn't run a scan" → [Fix it].

**Scan becomes three presets with no backend, profile or recursion controls:**

| Preset | What it maps to |
|---|---|
| **Quick Scan** | Downloads, Desktop, Documents, Mail Downloads, `~/Library/LaunchAgents`, `/Library/LaunchAgents` and `LaunchDaemons`, Login Items. Balanced profile. |
| **Scan a Folder…** | Picker, or drag and drop. Balanced, recursive. |
| **Full Scan** | Home folder (or `/` with Full Disk Access), Deep profile, default exclusions (`/System`, `/dev`, cloud placeholders). |

**Scanning is a focused sheet:** a progress ring, the current folder, "Found so far: 0", and a Stop button. Progress can never be off-screen (fixes G4).

**Results are action-first:**

- "2 threats found" → [Move all to Quarantine] (recommended) · [Review individually].
- Coverage gaps appear as one friendly line, e.g. "1 folder couldn't be read (needs permission) → Learn more".

**Quarantine** shows *file name first*, plus "Found on 5 Dec in Downloads" and two buttons: **Restore** and **Delete forever**.

**Automation** is one choice in Settings, a "Check my Mac automatically" toggle:

- Off.
- Daily, with a time picker.
- Weekly.
- "Watch my Downloads folder".

**Hidden in Simple mode:**

- Daemon mode, profiles, YARA, manual paths, transcripts and SHA-256s.
- Engine updates (only a "Update available" banner remains).
- Diagnostics (one "Export support report" button remains).

**Definitions** update automatically, with no notification unless updating fails for over 48 hours.

### Advanced mode (for power users)

Everything that exists today, plus:

- Sidebar: Home (the dashboard as it is now) · Scan · History · Quarantine · Automation · **Engine** (moved from Settings) · **Logs**.
- Scan: backend (ClamAV / Daemon / YARA), profile, recursion, per-scan exclusions, custom `clamscan` flags (validated), and "Save as preset".
- Live transcript pane, raw signature names, the SHA-256 copy button, and the exit code.
- History: search and filter, per-report delete, JSON/CSV export, and side-by-side comparison of two scans.
- Automation:
  - Multiple schedules with calendar times.
  - Per-schedule backend and profile.
  - LaunchAgent install and status.
  - Editable schedules.
- Exclusions manager and signature allow-list (.ign2).
- Diagnostics, daemon setup, manual paths, and Engine preview and upgrade.

### Implementation notes

1. Add `enum InterfaceMode { case simple, advanced }`, persisted in UserDefaults. The first-run assistant asks: "How do you want to use ClamAV Studio? ◉ Keep it simple ○ Show me everything". Expose it in Settings → General and in the View menu ("Show Advanced Interface", ⌥⌘A).
2. **Make modes views, not forks.** Build Simple screens (`SimpleHomeView`, `ScanPresetView`, `ScanProgressSheet`) as thin compositions over the same model, so both modes share one engine and one set of bugs. Advanced keeps today's views.
3. **Use a single copy source.** Introduce a `UserFacingText` layer that maps an outcome, coverage issue or signature to plain-language strings for Simple mode, while Advanced shows the raw values. This also fixes G1's raw-transcript headline in both modes.
4. **Add scan presets as a model type,** for example `ScanPreset { targets, profile, backend, exclusions }`. Simple mode uses three built-in presets; Advanced lets users create their own. Schedules then reference a preset instead of storing their own copies of the options.
5. **Don't lose state when switching modes.** Switching Advanced → Simple keeps advanced settings but hides them, and shows a small "Using custom settings" chip if any non-default option is still active, such as Daemon mode or a custom schedule.
6. **Do this after the AppModel split** (review §4). Otherwise both UIs grow on top of the 3,000-line model.

### Suggested order

1. Fix G1 and H1 (outcome classification plus a summary-based headline). This is needed by both modes.
2. Add `InterfaceMode`, `ScanPreset`, and the progress sheet (fixes G4).
3. Build the Simple Home and Scan screens, and the plain-language copy layer.
4. Restructure the Advanced sidebar, adding Engine and Logs and an editable Automation screen.
