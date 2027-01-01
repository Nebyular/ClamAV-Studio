import AppKit
import ClamAVCore
import Darwin
import Foundation
@preconcurrency import UserNotifications

extension AppModel {
    // MARK: - Timers

    func startTimers() {
        watchTimer = Timer.scheduledTimer(withTimeInterval: 5, repeats: true) { [weak self] _ in
            Task { @MainActor in
                guard let self else { return }
                self.runPendingWatchWork()
            }
        }
        watchTimer?.tolerance = 2

        scheduleTimer = Timer.scheduledTimer(withTimeInterval: 30, repeats: true) { [weak self] _ in
            Task { @MainActor in
                guard let self else { return }
                self.runDueSchedules()
                self.runAutomaticDefinitionUpdateIfNeeded()
                self.checkForAppUpdatesIfDue()
                self.refreshLaunchAgentStatuses()
                self.reloadReports()
            }
        }
        scheduleTimer?.tolerance = 10
    }

    // MARK: - Schedules

    func addSchedule(
        preset: ScanPreset,
        target: URL?,
        kind: ScheduleKind,
        intervalMinutes: Int,
        hour: Int,
        minute: Int,
        weekday: Int
    ) {
        if preset == .custom, target == nil {
            fail("Choose a file or folder on the Scan page before adding this schedule.")
            return
        }
        let backend = preset == .custom ? resolvedBackend(effectiveBackend) : presetBackend()
        if let readinessIssue = scanReadinessIssue(for: backend) {
            fail("Couldn't add the schedule. \(readinessIssue)")
            return
        }

        let schedule = ScanSchedule(
            targetPath: (target ?? homeURL).path,
            backend: backend,
            recursive: preset == .custom ? recursiveScan : true,
            intervalMinutes: max(intervalMinutes, 15),
            kind: kind,
            hour: hour,
            minute: minute,
            weekday: weekday,
            preset: preset
        )
        schedules.insert(schedule, at: 0)
        if persistSchedules() {
            refreshLaunchAgentStatus(for: schedule)
            addActivity("Scheduled \(schedule.title): \(schedule.cadenceDescription).", level: .success)
        }
    }

    func addScheduleFromCurrentTarget() {
        addSchedule(
            preset: .custom,
            target: scanTarget,
            kind: .interval,
            intervalMinutes: newScheduleIntervalMinutes,
            hour: 2,
            minute: 0,
            weekday: 2
        )
    }

    /// The one schedule the Simple interface manages: a Quick Scan.
    var simpleSchedule: ScanSchedule? {
        schedules.first { $0.effectivePreset == .quick }
    }

    /// Sets the Simple interface's automatic Quick Scan, or turns it off with nil.
    /// It runs as a background agent when possible, so the app need not be open.
    func setSimpleSchedule(_ kind: ScheduleKind?, hour: Int = 2, minute: Int = 0, weekday: Int = 2) {
        if let existing = simpleSchedule {
            if launchAgentStatus(for: existing)?.isInstalled == true {
                try? launchAgentManager.uninstall(schedule: existing)
                launchAgentStatuses.removeValue(forKey: existing.id)
            }
            schedules.removeAll { $0.id == existing.id }
            _ = persistSchedules()
        }
        guard let kind else {
            addActivity("Turned off automatic scans.", level: .note)
            return
        }
        addSchedule(preset: .quick, target: nil, kind: kind, intervalMinutes: 24 * 60, hour: hour, minute: minute, weekday: weekday)
        if let schedule = simpleSchedule, cliExecutableURL() != nil,
           Bundle.main.bundleURL.path.hasPrefix("/Applications/") {
            installLaunchAgent(for: schedule, confirmFirst: false)
        }
    }

    func updateSchedule(_ updated: ScanSchedule) {
        guard let index = schedules.firstIndex(where: { $0.id == updated.id }) else { return }
        let previous = schedules[index]
        schedules[index] = updated
        guard persistSchedules() else {
            schedules[index] = previous
            return
        }
        if launchAgentStatus(for: updated)?.isInstalled == true {
            installLaunchAgent(for: updated, confirmFirst: false)
        }
        addActivity("Updated schedule for \(updated.title): \(updated.cadenceDescription).", level: .success)
    }

    func runScheduleNow(_ schedule: ScanSchedule) {
        guard !workState.isBusy else { return }
        startScheduledScan(schedule, priority: .interactive)
    }

    func startScheduledScan(_ schedule: ScanSchedule, priority: EnginePriority) {
        markScheduleRun(schedule.id)
        switch schedule.effectivePreset {
        case .quick, .full:
            startPresetScan(schedule.effectivePreset, source: "Scheduled", scheduleID: schedule.id, priority: priority)
        case .custom:
            startScan(
                target: URL(fileURLWithPath: schedule.targetPath),
                source: "Scheduled",
                backendOverride: schedule.backend,
                recursive: schedule.recursive,
                scheduleID: schedule.id,
                priority: priority
            )
        }
    }

    func runDueSchedules() {
        guard !workState.isBusy else { return }
        guard let schedule = schedules.first(where: {
            $0.isDue(at: Date()) && launchAgentStatuses[$0.id]?.isLoaded != true
        }) else {
            return
        }
        if let reason = backgroundDeferralReason {
            // Try again on the next check instead of running now.
            persistenceStatus = "Scheduled scan is waiting because \(reason)."
            return
        }
        let backend = schedule.effectivePreset == .custom ? resolvedBackend(schedule.backend) : presetBackend()
        if let readinessIssue = scanReadinessIssue(for: backend) {
            markScheduleRun(schedule.id)
            addActivity("Skipped the scheduled scan of \(schedule.title). \(readinessIssue)", level: .warning)
            return
        }
        startScheduledScan(schedule, priority: .background)
    }

    func markScheduleRun(_ id: UUID) {
        guard let index = schedules.firstIndex(where: { $0.id == id }) else { return }
        schedules[index].lastRunAt = Date()
        _ = persistSchedules()
    }

    // MARK: - Background agents

    var backgroundScanOptions: BackgroundScanOptions {
        BackgroundScanOptions(
            skipCloudOnlyFiles: skipCloudOnlyFiles,
            includeMediaLibraries: includeMediaLibraries,
            pauseOnBattery: pauseBackgroundScansOnBattery,
            userExclusions: userExclusions,
            engineSocketPath: engineSocketPath,
            sizeLimit: scanSizeLimit,
            warnsAboutLargeFiles: warnsAboutLargeFiles,
            detectsUnwantedApps: detectsUnwantedApps,
            allowedFilesPath: try? storage.allowedFilesURL().path,
            updaterPath: automaticDefinitionUpdatesEnabled ? installation.updater?.path : nil,
            freshclamDirectory: try? storage.freshclamDirectory().path
        )
    }

    func installLaunchAgent(for schedule: ScanSchedule) {
        installLaunchAgent(for: schedule, confirmFirst: true)
    }

    func installLaunchAgent(for schedule: ScanSchedule, confirmFirst: Bool) {
        let bundlePath = Bundle.main.bundleURL.path
        let userApplications = homeURL.appendingPathComponent("Applications").path + "/"
        guard bundlePath.hasPrefix("/Applications/") || bundlePath.hasPrefix(userApplications) else {
            fail("Move ClamAV Studio to your Applications folder first. Background schedules stop working if the app moves.")
            return
        }
        guard let cliExecutable = cliExecutableURL() else {
            fail("This copy of ClamAV Studio is missing the part that runs background scans (ClamAVStudioCLI). If you built it yourself, use Scripts/build-app.sh.")
            return
        }
        let backend = schedule.effectivePreset == .custom ? resolvedBackend(schedule.backend) : presetBackend()
        if let readinessIssue = scanReadinessIssue(for: backend) {
            fail("Couldn't set up the background schedule. \(readinessIssue)")
            return
        }
        if confirmFirst {
            guard confirm(
                title: "Run this schedule in the background?",
                button: "Run in Background",
                message: "macOS will run this scan even when ClamAV Studio is closed. Protected folders may need Full Disk Access."
            ) else {
                return
            }
        }

        // A background scan runs clamscan unless the app's engine is loaded.
        let scanner = backend == .engine ? installation.scanner : installation.executable(for: backend)
        do {
            _ = try launchAgentManager.install(
                schedule: schedule,
                cliExecutable: cliExecutable,
                scannerExecutable: scanner,
                databasePath: installation.signatureDatabase,
                yaraRulesPath: url(from: yaraRulesPath),
                outputDirectory: try storage.reportsDirectory(),
                notifyOnCompletion: notificationIsEnabled(.scanCompleted),
                notifyOnMalware: notificationIsEnabled(.malware),
                notifyOnFailure: notificationIsEnabled(.failure),
                backgroundOptions: backgroundScanOptions
            )
            if schedule.isEnabled {
                try launchAgentManager.load(schedule: schedule)
                addActivity("\(schedule.title) will now run in the background.", level: .success)
            } else {
                addActivity("\(schedule.title) is set to run in the background, but it's paused.", level: .success)
            }
            defaults.set(backgroundAgentSignature, forKey: "backgroundAgentSignature")
            refreshLaunchAgentStatus(for: schedule)
        } catch {
            fail("Couldn't set up the background schedule: \(error.localizedDescription)")
        }
    }

    private var backgroundAgentSignature: String {
        let options = backgroundScanOptions
        let parts = [
            String(options.skipCloudOnlyFiles), String(options.includeMediaLibraries), String(options.pauseOnBattery),
            options.sizeLimit.rawValue, String(options.warnsAboutLargeFiles), String(options.detectsUnwantedApps),
            options.updaterPath ?? "",
            options.userExclusions.map(\.pattern).joined(separator: "|"),
            String(notificationIsEnabled(.scanCompleted)), String(notificationIsEnabled(.malware)), String(notificationIsEnabled(.failure)),
            installation.scanner?.path ?? "", installation.signatureDatabase?.path ?? "", yaraRulesPath
        ]
        return parts.joined(separator: ";")
    }

    /// Background agents capture settings when installed. Rewrite them when
    /// those settings change, so a background scan never runs on stale options.
    func reinstallLoadedBackgroundAgents() {
        let signature = backgroundAgentSignature
        guard defaults.string(forKey: "backgroundAgentSignature") != signature else { return }
        let installed = schedules.filter { launchAgentStatuses[$0.id]?.isInstalled == true }
        guard !installed.isEmpty else {
            defaults.set(signature, forKey: "backgroundAgentSignature")
            return
        }
        for schedule in installed {
            installLaunchAgent(for: schedule, confirmFirst: false)
        }
        addActivity("Applied the new settings to \(counted(installed.count, "background schedule")).", level: .note)
    }

    func refreshLaunchAgentStatus(for schedule: ScanSchedule) {
        let manager = launchAgentManager
        Task.detached(priority: .utility) {
            let status = try? manager.status(for: schedule)
            await MainActor.run { [weak self] in
                if let status {
                    self?.launchAgentStatuses[schedule.id] = status
                } else {
                    self?.launchAgentStatuses.removeValue(forKey: schedule.id)
                }
            }
        }
    }

    /// launchctl is queried off the main thread so the UI never waits on it.
    func refreshLaunchAgentStatuses() {
        let manager = launchAgentManager
        let current = schedules
        Task.detached(priority: .utility) {
            var statuses: [UUID: LaunchAgentStatus] = [:]
            for schedule in current {
                if let status = try? manager.status(for: schedule) {
                    statuses[schedule.id] = status
                }
            }
            let finished = statuses
            await MainActor.run { [weak self] in
                self?.launchAgentStatuses = finished
                // Agents from an older version, or from before a tool moved, are rewritten.
                if self?.installation.canScan == true {
                    self?.reinstallLoadedBackgroundAgents()
                }
            }
        }
    }

    // MARK: - Folder Watch

    func setFolderWatch(_ enabled: Bool) {
        guard enabled else {
            folderWatchEnabled = false
            defaults.set(false, forKey: DefaultsKey.folderWatchEnabled)
            stopFolderWatch()
            scheduleEngineIdleStop()
            return
        }
        if watchedURL == nil {
            // Choosing a folder turns it on.
            chooseWatchedFolder()
            return
        }
        folderWatchEnabled = true
        defaults.set(true, forKey: DefaultsKey.folderWatchEnabled)
        startFolderWatch()
        offerOpenAtLogin(reason: "Folder Watch only works while ClamAV Studio is open.")
    }

    /// Folder Watch has its own folder, separate from the one on the Scan page.
    func chooseWatchedFolder() {
        let panel = NSOpenPanel()
        panel.title = "Choose a Folder to Watch"
        panel.prompt = "Watch"
        panel.canChooseFiles = false
        panel.canChooseDirectories = true
        panel.allowsMultipleSelection = false
        panel.directoryURL = watchedURL

        guard panel.runModal() == .OK, let url = panel.url else { return }
        watchedURL = url
        bookmarkStore.save(url, for: .watchedFolder)
        setFolderWatch(true)
    }

    /// If this fails the switch stays on, and it tries again when ClamAV is
    /// next checked or a drive is connected.
    func startFolderWatch() {
        stopFolderWatch()
        guard let target = watchedURL else {
            folderWatchStatus = "Choose a folder to watch."
            return
        }
        if let readinessIssue = scanReadinessIssue(for: presetBackend()) {
            folderWatchStatus = "Waiting. \(readinessIssue)"
            return
        }

        do {
            let watcher = try FolderWatcher(target: target) { [weak self] paths in
                Task { @MainActor in
                    self?.folderWatchReceived(paths)
                }
            }
            try watcher.start()
            folderWatcher = watcher
            folderWatchStatus = "Watching \(target.lastPathComponent)"
            addActivity("Folder Watch turned on for \(target.lastPathComponent).", level: .success)
            engineIdleTask?.cancel()
        } catch {
            folderWatchStatus = "Can't watch \(target.lastPathComponent): \(error.localizedDescription)"
            addActivity(folderWatchStatus, level: .warning)
        }
    }

    func stopFolderWatch() {
        folderWatchDebounceTask?.cancel()
        folderWatchDebounceTask = nil
        folderWatcher?.stop()
        folderWatcher = nil
        folderWatchHasPendingChanges = false
        folderWatchPendingPaths.removeAll()
        folderWatchStatus = "Off"
    }

    /// Paths ClamAV Studio writes itself. Watching them would make every
    /// saved report trigger another scan.
    var ownWritePaths: [String] {
        var paths: [String] = []
        if let support = try? storage.supportDirectory() {
            paths.append(support.path)
        }
        paths.append(homeURL.appendingPathComponent("Library/Logs/ClamAV Studio").path)
        paths.append(NSTemporaryDirectory() + "ClamAV Studio")
        return paths
    }

    func isOwnWrite(_ path: String) -> Bool {
        ownWritePaths.contains { path == $0 || path.hasPrefix($0.hasSuffix("/") ? $0 : $0 + "/") }
    }

    func folderWatchReceived(_ paths: [String]) {
        guard folderWatchEnabled, watchedURL != nil else { return }
        let relevant = paths.filter { !isOwnWrite($0) }
        guard !relevant.isEmpty else { return }
        folderWatchPendingPaths.formUnion(relevant)
        folderWatchHasPendingChanges = true
        folderWatchStatus = "Files changed. Waiting for them to finish saving…"
        folderWatchDebounceTask?.cancel()
        folderWatchDebounceTask = Task { [weak self] in
            try? await Task.sleep(nanoseconds: 2_000_000_000)
            guard !Task.isCancelled else { return }
            self?.flushFolderWatch()
        }
    }

    func flushFolderWatch() {
        guard folderWatchEnabled, let root = watchedURL else { return }
        if let reason = backgroundDeferralReason {
            folderWatchStatus = "Waiting because \(reason)."
            return
        }
        let files = Self.existingRegularFiles(Array(folderWatchPendingPaths))
        folderWatchPendingPaths.removeAll()
        folderWatchHasPendingChanges = false
        guard !files.isEmpty else {
            folderWatchStatus = "Watching \(root.lastPathComponent)"
            return
        }

        // A huge burst (an unzip, a sync) is cheaper to scan as one folder scan.
        if files.count > 5_000 {
            if workState.isBusy {
                folderWatchPendingPaths.insert(root.path)
                folderWatchHasPendingChanges = true
                folderWatchStatus = "Files changed. They'll be checked when the current task finishes."
                return
            }
            folderWatchStatus = "A lot of files changed, so checking all of \(root.lastPathComponent)…"
            startScan(target: root, source: "Folder Watch", backendOverride: presetBackend(), recursive: true, priority: .background)
            return
        }

        folderWatchStatus = "Checking \(counted(files.count, "changed file"))…"
        runQuietScan(paths: files, source: "Folder Watch") { [weak self] report in
            guard let self, self.folderWatchEnabled else { return }
            let time = Date().formatted(date: .omitted, time: .shortened)
            switch report.outcome {
            case .threatsFound:
                self.folderWatchStatus = "Found a threat at \(time)."
            case .noThreatsFound:
                self.folderWatchStatus = "Checked \(counted(files.count, "file")) at \(time). No threats found."
            case .incomplete, .failed, .cancelled:
                self.folderWatchStatus = "Couldn't fully check \(counted(files.count, "changed file")) at \(time)."
            }
        }
    }

    /// Called when the app becomes idle, so queued watch work starts promptly.
    func runPendingWatchWork() {
        if folderWatchHasPendingChanges, folderWatchDebounceTask == nil || folderWatchDebounceTask?.isCancelled == true {
            flushFolderWatch()
        }
        if !downloadsPendingPaths.isEmpty, downloadsDebounceTask == nil || downloadsDebounceTask?.isCancelled == true {
            flushDownloadsGuard()
        }
    }

    nonisolated static func existingRegularFiles(_ paths: [String]) -> [String] {
        paths.filter { path in
            var info = stat()
            return lstat(path, &info) == 0 && (info.st_mode & S_IFMT) == S_IFREG
        }
    }

    // MARK: - Downloads guard

    var downloadsGuardFolders: [URL] {
        [
            homeURL.appendingPathComponent("Downloads"),
            homeURL.appendingPathComponent("Desktop"),
            homeURL.appendingPathComponent("Library/Containers/com.apple.mail/Data/Library/Mail Downloads"),
            homeURL.appendingPathComponent("Library/Mail Downloads")
        ].filter { fileManager.fileExists(atPath: $0.path) }
    }

    func setDownloadsGuard(_ enabled: Bool) {
        downloadsGuardEnabled = enabled
        defaults.set(enabled, forKey: DefaultsKey.downloadsGuardEnabled)
        if enabled {
            startDownloadsGuard()
            offerOpenAtLogin(reason: "New downloads are only checked while ClamAV Studio is open.")
        } else {
            stopDownloadsGuard()
            scheduleEngineIdleStop()
        }
    }

    func startDownloadsGuard() {
        stopDownloadsGuard()
        guard scanReadinessIssue(for: presetBackend()) == nil else {
            downloadsGuardStatus = "Waiting for ClamAV to be ready"
            return
        }
        var watchers: [FolderWatcher] = []
        for folder in downloadsGuardFolders {
            guard let watcher = try? FolderWatcher(target: folder, changeHandler: { [weak self] paths in
                Task { @MainActor in
                    self?.downloadsReceived(paths)
                }
            }) else { continue }
            do {
                try watcher.start()
                watchers.append(watcher)
            } catch {
                addActivity("Couldn't watch for new downloads in \(folder.lastPathComponent): \(error.localizedDescription)", level: .warning)
            }
        }
        downloadsWatchers = watchers
        downloadsGuardStatus = watchers.isEmpty
            ? "Couldn't watch the Downloads folder."
            : Self.downloadsGuardOnText
        engineIdleTask?.cancel()
        // Load the engine now so the first download is checked instantly.
        if let engine = managedEngineInstance() {
            Task { try? await engine.ensureRunning() }
        }
    }

    static let downloadsGuardOnText = "On. New files are checked once they finish downloading."

    func stopDownloadsGuard() {
        downloadsDebounceTask?.cancel()
        downloadsDebounceTask = nil
        downloadsWatchers.forEach { $0.stop() }
        downloadsWatchers = []
        downloadsPendingPaths.removeAll()
        checkedDownloads.removeAll()
        downloadsGuardStatus = "Off"
    }

    /// Browsers write to a temporary name and rename it when the download is
    /// done, so the finished file arrives here as its own change.
    func downloadsReceived(_ paths: [String]) {
        let candidates = paths.filter { !DownloadFiles.isPartial($0) && !isOwnWrite($0) }
        guard !candidates.isEmpty else { return }
        downloadsPendingPaths.formUnion(candidates)
        scheduleDownloadsFlush()
    }

    private func scheduleDownloadsFlush() {
        // Not restarted by later events, so a busy folder can't postpone it forever.
        guard downloadsDebounceTask == nil else { return }
        let before = downloadStamps(downloadsPendingPaths)
        downloadsDebounceTask = Task { [weak self] in
            try? await Task.sleep(nanoseconds: 2_000_000_000)
            guard !Task.isCancelled else { return }
            self?.flushDownloadsGuard(comparedTo: before)
        }
    }

    private func downloadStamps(_ paths: Set<String>) -> [String: DownloadFiles.Stamp] {
        paths.reduce(into: [:]) { $0[$1] = DownloadFiles.stamp($1) }
    }

    /// Checks files that haven't changed since `before`; the rest wait another round.
    func flushDownloadsGuard(comparedTo before: [String: DownloadFiles.Stamp] = [:]) {
        downloadsDebounceTask = nil
        let now = downloadStamps(downloadsPendingPaths)
        let settled = now.filter { before[$0.key] == $0.value }
        downloadsPendingPaths = Set(now.keys).subtracting(settled.keys)
        if !downloadsPendingPaths.isEmpty {
            scheduleDownloadsFlush()
        }

        // Empty files are placeholders some browsers leave under the final name.
        let files = settled
            .filter { $0.value.size > 0 && checkedDownloads[$0.key] != $0.value && Self.isNewDownload($0.key) }
        guard !files.isEmpty else { return }
        let usesFastEngine = managedEngineInstance() != nil
        if !usesFastEngine, workState.isBusy {
            // Without the fast engine only one scan can run. runPendingWatchWork retries.
            downloadsPendingPaths.formUnion(files.keys)
            return
        }
        let paths = files.keys.sorted()
        let names = paths.count == 1 ? URL(fileURLWithPath: paths[0]).lastPathComponent : "\(paths.count) new files"
        downloadsGuardStatus = usesFastEngine ? "Checking \(names)…" : Self.downloadsGuardOnText
        runQuietScan(paths: paths, source: "New downloads") { [weak self] report in
            guard let self else { return }
            let time = Date().formatted(date: .omitted, time: .shortened)
            switch report.outcome {
            case .threatsFound:
                self.downloadsGuardStatus = "Found a threat in \(names) at \(time)."
            case .noThreatsFound:
                if self.checkedDownloads.count > 2_000 { self.checkedDownloads.removeAll() }
                let skipped = Set(report.coverage?.unreadable.map(\.path) ?? [])
                self.checkedDownloads.merge(files.filter { !skipped.contains($0.key) }) { $1 }
                self.downloadsGuardStatus = "Checked \(names) at \(time). No threats found."
            case .incomplete, .failed, .cancelled:
                self.downloadsGuardStatus = "Couldn't fully check \(names) at \(time)."
            }
        }
    }

    /// Files macOS marked as downloaded (browsers, Mail, AirDrop, Messages).
    nonisolated static func isNewDownload(_ path: String) -> Bool {
        getxattr(path, "com.apple.quarantine", nil, 0, 0, XATTR_NOFOLLOW) >= 0
    }

    // MARK: - External drives

    func startVolumeObserver() {
        guard volumeObserver == nil else { return }
        volumeObserver = NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.didMountNotification,
            object: nil,
            queue: .main
        ) { [weak self] note in
            let url = note.userInfo?[NSWorkspace.volumeURLUserInfoKey] as? URL
            Task { @MainActor in
                self?.volumeMounted(url)
            }
        }
        NotificationPresenter.shared.volumeScanHandler = { [weak self] path in
            Task { @MainActor in
                self?.scanItems([URL(fileURLWithPath: path)], source: "External drive")
                AppWindows.shared.showMain()
            }
        }
    }

    func volumeMounted(_ url: URL?) {
        if folderWatchEnabled, folderWatcher == nil {
            if watchedURL == nil { watchedURL = bookmarkStore.resolve(.watchedFolder) }
            startFolderWatch()
        }
        guard externalDrivePromptEnabled, let url, !AppUpdateInstaller.isUpdateImage(url) else { return }
        let keys: Set<URLResourceKey> = [.volumeIsRemovableKey, .volumeIsEjectableKey, .volumeIsInternalKey, .volumeIsLocalKey, .volumeNameKey]
        guard let values = try? url.resourceValues(forKeys: keys),
              values.volumeIsLocal == true,
              values.volumeIsInternal != true,
              values.volumeIsRemovable == true || values.volumeIsEjectable == true else {
            return
        }
        let name = values.volumeName ?? url.lastPathComponent
        addActivity("\(name) was connected.", level: .note)

        let content = UNMutableNotificationContent()
        content.title = "Scan \(name)?"
        content.body = "A drive was connected. ClamAV Studio never scans drives automatically."
        content.categoryIdentifier = NotificationPresenter.volumeCategory
        content.userInfo = ["volumePath": url.path]
        let request = UNNotificationRequest(identifier: "volume-\(url.path)", content: content, trigger: nil)
        // Asks for permission the first time.
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound, .badge]) { [weak self] granted, _ in
            if granted {
                UNUserNotificationCenter.current().add(request)
            }
            Task { @MainActor in
                self?.refreshNotificationSettings()
                if !granted {
                    self?.askToScanDrive(url, name: name)
                }
            }
        }
    }

    /// Used when notifications are off. Otherwise nothing would ask at all.
    private func askToScanDrive(_ url: URL, name: String) {
        guard canStartQuickScan else { return }
        NSApp.activate(ignoringOtherApps: true)
        let alert = NSAlert()
        alert.messageText = "Scan \(name)?"
        alert.informativeText = "You connected a drive. You can turn this question off under Automation in Advanced mode."
        alert.addButton(withTitle: "Scan Drive")
        alert.addButton(withTitle: "Not Now")
        guard alert.runModal() == .alertFirstButtonReturn else { return }
        scanItems([url], source: "External drive")
        AppWindows.shared.showMain()
    }
}
