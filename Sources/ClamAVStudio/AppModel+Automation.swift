import AppKit
import ClamAVCore
import Darwin
import Foundation
import UserNotifications

extension AppModel {
    // MARK: - Timers

    func startTimers() {
        metricsTimer = Timer.scheduledTimer(withTimeInterval: 5, repeats: true) { [weak self] _ in
            Task { @MainActor in
                guard let self else { return }
                self.systemMetrics = SystemMetrics.current(fileManager: self.fileManager)
                self.runPendingWatchWork()
            }
        }
        metricsTimer?.tolerance = 2

        scheduleTimer = Timer.scheduledTimer(withTimeInterval: 30, repeats: true) { [weak self] _ in
            Task { @MainActor in
                guard let self else { return }
                self.runDueSchedules()
                self.runAutomaticDefinitionUpdateIfNeeded()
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
            fail("Choose a scan target before creating a schedule.")
            return
        }
        let backend = preset == .custom ? resolvedBackend(effectiveBackend) : presetBackend()
        if let readinessIssue = scanReadinessIssue(for: backend) {
            fail("Schedule cannot be created: \(readinessIssue)")
            return
        }

        let schedule = ScanSchedule(
            targetPath: (target ?? homeURL).path,
            profile: profileFor(backend),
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
            addActivity("Scheduled \(schedule.title): \(schedule.cadenceDescription.lowercased()).", level: .success)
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
            addActivity("Automatic check turned off.", level: .note)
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
        addActivity("Updated schedule for \(updated.title): \(updated.cadenceDescription.lowercased()).", level: .success)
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
                profile: schedule.profile,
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
            persistenceStatus = "Scheduled scan postponed: \(reason)."
            return
        }
        let backend = schedule.effectivePreset == .custom ? resolvedBackend(schedule.backend) : presetBackend()
        if let readinessIssue = scanReadinessIssue(for: backend) {
            markScheduleRun(schedule.id)
            addActivity("Skipped scheduled scan for \(schedule.title): \(readinessIssue)", level: .warning)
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
            engineSocketPath: engineSocketPath
        )
    }

    func installLaunchAgent(for schedule: ScanSchedule) {
        installLaunchAgent(for: schedule, confirmFirst: true)
    }

    func installLaunchAgent(for schedule: ScanSchedule, confirmFirst: Bool) {
        let bundlePath = Bundle.main.bundleURL.path
        let userApplications = homeURL.appendingPathComponent("Applications").path + "/"
        guard bundlePath.hasPrefix("/Applications/") || bundlePath.hasPrefix(userApplications) else {
            fail("Move ClamAV Studio to Applications before installing a background schedule. This keeps the schedule working after a disk image is ejected.")
            return
        }
        guard let cliExecutable = cliExecutableURL() else {
            fail("ClamAVStudioCLI was not found. Build the app bundle with Scripts/build-app.sh first.")
            return
        }
        let backend = schedule.effectivePreset == .custom ? resolvedBackend(schedule.backend) : presetBackend()
        if let readinessIssue = scanReadinessIssue(for: backend) {
            fail("Background agent cannot be installed: \(readinessIssue)")
            return
        }
        if confirmFirst {
            guard confirm(
                title: "Run This Schedule in the Background?",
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
                clamdConfigPath: backend == .clamdscan ? (url(from: clamdConfigPath) ?? daemonReadiness.configurationPath) : nil,
                yaraRulesPath: url(from: yaraRulesPath),
                outputDirectory: try storage.reportsDirectory(),
                notifyOnCompletion: notificationIsEnabled(.scanCompleted),
                notifyOnMalware: notificationIsEnabled(.malware),
                notifyOnFailure: notificationIsEnabled(.failure),
                backgroundOptions: backgroundScanOptions
            )
            if schedule.isEnabled {
                try launchAgentManager.load(schedule: schedule)
                addActivity("Background schedule ready for \(schedule.title).", level: .success)
            } else {
                addActivity("Installed a paused background schedule for \(schedule.title).", level: .success)
            }
            defaults.set(backgroundAgentSignature, forKey: "backgroundAgentSignature")
            refreshLaunchAgentStatus(for: schedule)
        } catch {
            fail("Could not install the background schedule: \(error.localizedDescription)")
        }
    }

    private var backgroundAgentSignature: String {
        let options = backgroundScanOptions
        let parts = [
            String(options.skipCloudOnlyFiles), String(options.includeMediaLibraries), String(options.pauseOnBattery),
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
        addActivity("Updated \(installed.count) background schedule(s) with the new settings.", level: .note)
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
            }
        }
    }

    // MARK: - Folder Watch

    func setFolderWatch(_ enabled: Bool) {
        folderWatchEnabled = enabled
        if enabled {
            startFolderWatch()
        } else {
            stopFolderWatch()
            scheduleEngineIdleStop()
        }
    }

    func startFolderWatch() {
        stopFolderWatch()

        guard let target = scanTarget else {
            folderWatchEnabled = false
            fail("Choose a scan target before turning on Folder Watch.")
            return
        }
        if let readinessIssue = scanReadinessIssue(for: presetBackend()) {
            folderWatchEnabled = false
            fail("Folder Watch cannot start: \(readinessIssue)")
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
            watchedURL = target
            folderWatchStatus = "Watching \(target.lastPathComponent). Only changed files are scanned."
            addActivity("Folder Watch turned on for \(target.lastPathComponent).", level: .success)
            engineIdleTask?.cancel()
        } catch {
            folderWatchEnabled = false
            folderWatchStatus = "Could not start: \(error.localizedDescription)"
            fail("Could not watch \(target.lastPathComponent): \(error.localizedDescription)")
        }
    }

    func stopFolderWatch() {
        folderWatchDebounceTask?.cancel()
        folderWatchDebounceTask = nil
        folderWatcher?.stop()
        folderWatcher = nil
        folderWatchHasPendingChanges = false
        folderWatchPendingPaths.removeAll()
        watchedURL = nil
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
        folderWatchStatus = "Changes detected. Waiting for files to finish writing…"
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
            folderWatchStatus = "Paused: \(reason). Changes will be scanned later."
            return
        }
        let files = Self.existingRegularFiles(Array(folderWatchPendingPaths))
        folderWatchPendingPaths.removeAll()
        folderWatchHasPendingChanges = false
        guard !files.isEmpty else {
            folderWatchStatus = "Watching \(root.lastPathComponent). Only changed files are scanned."
            return
        }

        // A huge burst (an unzip, a sync) is cheaper to scan as one folder scan.
        if files.count > 5_000 {
            if workState.isBusy {
                folderWatchPendingPaths.insert(root.path)
                folderWatchHasPendingChanges = true
                folderWatchStatus = "Changes queued until the current task finishes."
                return
            }
            folderWatchStatus = "Many files changed. Scanning \(root.lastPathComponent)…"
            startScan(target: root, source: "Folder Watch", backendOverride: presetBackend(), recursive: true, priority: .background)
            return
        }

        folderWatchStatus = "Scanning \(files.count) changed file(s)…"
        runQuietScan(paths: files, source: "Folder Watch") { [weak self] report in
            guard let self, self.folderWatchEnabled else { return }
            let time = Date().formatted(date: .omitted, time: .shortened)
            self.folderWatchStatus = report.outcome == .threatsFound
                ? "Threat found at \(time). See History."
                : "Last checked \(files.count) file(s) at \(time): no threats."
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
        } else {
            stopDownloadsGuard()
            scheduleEngineIdleStop()
        }
    }

    func startDownloadsGuard() {
        stopDownloadsGuard()
        guard scanReadinessIssue(for: presetBackend()) == nil else {
            downloadsGuardStatus = "Waiting for ClamAV to be ready."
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
                addActivity("Downloads guard could not watch \(folder.lastPathComponent): \(error.localizedDescription)", level: .warning)
            }
        }
        downloadsWatchers = watchers
        downloadsGuardStatus = watchers.isEmpty
            ? "Could not watch the Downloads folder."
            : "On. New downloads are checked automatically."
        engineIdleTask?.cancel()
        // Load the engine now so the first download is checked instantly.
        if let engine = managedEngineInstance() {
            Task { try? await engine.ensureRunning() }
        }
    }

    func stopDownloadsGuard() {
        downloadsDebounceTask?.cancel()
        downloadsDebounceTask = nil
        downloadsWatchers.forEach { $0.stop() }
        downloadsWatchers = []
        downloadsPendingPaths.removeAll()
        downloadsGuardStatus = "Off"
    }

    static let partialDownloadExtensions: Set<String> = ["crdownload", "download", "part", "partial", "opdownload", "tmp"]

    func downloadsReceived(_ paths: [String]) {
        let candidates = paths.filter { path in
            let ext = (path as NSString).pathExtension.lowercased()
            return !Self.partialDownloadExtensions.contains(ext) && !isOwnWrite(path)
        }
        guard !candidates.isEmpty else { return }
        downloadsPendingPaths.formUnion(candidates)
        downloadsDebounceTask?.cancel()
        downloadsDebounceTask = Task { [weak self] in
            // Let the download finish writing before it is opened.
            try? await Task.sleep(nanoseconds: 3_000_000_000)
            guard !Task.isCancelled else { return }
            self?.flushDownloadsGuard()
        }
    }

    func flushDownloadsGuard() {
        downloadsDebounceTask = nil
        let files = Self.existingRegularFiles(Array(downloadsPendingPaths)).filter(Self.isNewDownload)
        downloadsPendingPaths.removeAll()
        guard !files.isEmpty else { return }
        let names = files.count == 1 ? URL(fileURLWithPath: files[0]).lastPathComponent : "\(files.count) new files"
        downloadsGuardStatus = "Checking \(names)…"
        runQuietScan(paths: files, source: "Downloads guard") { [weak self] report in
            guard let self else { return }
            let time = Date().formatted(date: .omitted, time: .shortened)
            self.downloadsGuardStatus = report.outcome == .threatsFound
                ? "Threat found in \(names) at \(time)."
                : "Checked \(names) at \(time): no threats."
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
                NSApp.activate(ignoringOtherApps: true)
            }
        }
    }

    func volumeMounted(_ url: URL?) {
        guard externalDrivePromptEnabled, let url else { return }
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
        UNUserNotificationCenter.current().add(
            UNNotificationRequest(identifier: "volume-\(url.path)", content: content, trigger: nil)
        )
    }
}
