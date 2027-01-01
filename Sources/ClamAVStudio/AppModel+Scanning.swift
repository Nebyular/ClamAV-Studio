import AppKit
import ClamAVCore
import Foundation

/// Everything one scan needs, whatever started it.
struct ScanRequest {
    var scope: ScanScope
    var preset: ScanPreset
    var backend: ScanBackend
    var profile: ScanProfile
    var source: String
    var scheduleID: UUID?
    var priority: EnginePriority
}

extension AppModel {
    // MARK: - Entry points

    /// Scans the remembered target with the selected engine and profile (Advanced Scan page).
    func startScan() {
        guard let target = scanTarget else {
            fail("Choose something to scan first.")
            return
        }
        startScan(target: target, source: "Manual")
    }

    func startQuickScan(source: String = "Manual") {
        startPresetScan(.quick, source: source, priority: .interactive)
    }

    func startFullScan(source: String = "Manual") {
        guard confirmFullScanIfNeeded() else { return }
        startPresetScan(.full, source: source, priority: .interactive)
    }

    func scanDownloadsFolder() {
        scanItems([homeURL.appendingPathComponent("Downloads")], source: "Manual")
    }

    /// "Scan Folder…": choose any number of files and folders and scan them now.
    /// The remembered target is not changed.
    func chooseAndScanItems() {
        let panel = NSOpenPanel()
        panel.title = "Choose Files or Folders to Scan"
        panel.prompt = "Scan"
        panel.canChooseFiles = true
        panel.canChooseDirectories = true
        panel.allowsMultipleSelection = true
        panel.canCreateDirectories = false
        panel.treatsFilePackagesAsDirectories = false

        guard panel.runModal() == .OK, !panel.urls.isEmpty else { return }
        scanItems(panel.urls, source: "Manual")
    }

    /// Scans exactly these items: drag and drop, the Dock icon, the Services
    /// menu, recent targets and the external-drive prompt all come here.
    func scanItems(_ urls: [URL], source: String) {
        let existing = urls.map(\.standardizedFileURL).filter { fileManager.fileExists(atPath: $0.path) }
        guard !existing.isEmpty else {
            fail("Those files aren't there any more.")
            return
        }
        guard !workState.isBusy else {
            fail("Something else is running. Try again when it's done.")
            return
        }
        rememberRecentTargets(existing)
        let backend = presetBackend()
        runScan(ScanRequest(
            scope: makeScope(preset: .custom, targets: existing, recursive: true),
            preset: .custom,
            backend: backend,
            profile: profileFor(backend),
            source: source,
            scheduleID: nil,
            priority: .interactive
        ))
    }

    /// Chooses the remembered target used by the Advanced Scan page and schedules.
    func chooseScanTarget() {
        let panel = NSOpenPanel()
        panel.title = "Choose What to Scan"
        panel.prompt = "Choose"
        panel.canChooseFiles = true
        panel.canChooseDirectories = true
        panel.allowsMultipleSelection = false
        panel.canCreateDirectories = false

        guard panel.runModal() == .OK, let url = panel.url else { return }
        setScanTarget(url)
    }

    func setScanTarget(_ url: URL) {
        scanTarget = url
        bookmarkStore.save(url, for: .scanTarget)
        rememberRecentTargets([url])
        addActivity("Chose \(url.lastPathComponent) to scan.", level: .note)
        if folderWatchEnabled {
            startFolderWatch()
        }
    }

    /// Single-target scan used by the Scan page, schedules and Folder Watch fallbacks.
    func startScan(
        target: URL?,
        source: String,
        profile: ScanProfile? = nil,
        backendOverride: ScanBackend? = nil,
        recursive: Bool? = nil,
        scheduleID: UUID? = nil,
        priority: EnginePriority = .interactive
    ) {
        guard let target else {
            fail("Choose something to scan first.")
            return
        }
        let backend = resolvedBackend(backendOverride ?? effectiveBackend)
        if backend == .yara, !advancedOptionsEnabled {
            fail("Switch to Advanced to scan with YARA.")
            return
        }
        let requestedProfile = profile ?? selectedProfile
        let profiles = ScanProfile.available(for: backend)
        let scanProfile = profiles.contains(requestedProfile) ? requestedProfile : (profiles.first ?? .deep)
        runScan(ScanRequest(
            scope: makeScope(preset: .custom, targets: [target], recursive: recursive ?? recursiveScan),
            preset: .custom,
            backend: backend,
            profile: scanProfile,
            source: source,
            scheduleID: scheduleID,
            priority: priority
        ))
    }

    func startPresetScan(_ preset: ScanPreset, source: String, scheduleID: UUID? = nil, priority: EnginePriority) {
        if priority == .interactive, !explainPrivacyPromptsIfNeeded() {
            return
        }
        let backend = presetBackend()
        runScan(ScanRequest(
            scope: makeScope(preset: preset, targets: [], recursive: true),
            preset: preset,
            backend: backend,
            profile: profileFor(backend),
            source: source,
            scheduleID: scheduleID,
            priority: priority
        ))
    }

    func cancelScan() {
        guard workState == .scanning else { return }
        liveScan?.isCancelling = true
        scanRecorder?.cancel()
        scanTask?.cancel()
        addActivity("Stopping the scan.", level: .warning)
    }

    // MARK: - Readiness

    var homeURL: URL {
        fileManager.homeDirectoryForCurrentUser
    }

    /// The engine a scan really uses: the fast engine falls back to clamscan
    /// when clamd is not installed.
    func resolvedBackend(_ requested: ScanBackend) -> ScanBackend {
        if requested == .engine, installation.daemon == nil {
            return .clamscan
        }
        return requested
    }

    /// Presets and dropped items scan through the fast engine or clamscan,
    /// never YARA or an external daemon.
    func presetBackend() -> ScanBackend {
        if interfaceMode == .advanced, selectedBackend == .clamscan {
            return .clamscan
        }
        return resolvedBackend(.engine)
    }

    func profileFor(_ backend: ScanBackend) -> ScanProfile {
        let profiles = ScanProfile.available(for: backend)
        if profiles.contains(selectedProfile) {
            return selectedProfile
        }
        return profiles.first ?? .deep
    }

    var canStartQuickScan: Bool {
        startBlockedReason(for: presetBackend(), needsTarget: false) == nil
    }

    /// Why the Start button is disabled, in plain language, or nil if it can start.
    var startScanBlockedReason: String? {
        startBlockedReason(for: resolvedBackend(effectiveBackend), needsTarget: true)
    }

    func startBlockedReason(for backend: ScanBackend, needsTarget: Bool) -> String? {
        switch workState {
        case .scanning:
            return "A scan is already running."
        case .updating:
            return "Wait for the update to finish."
        case .installing:
            return "Wait for ClamAV to finish installing."
        case .detecting:
            return "Checking ClamAV…"
        case .configuring:
            return "Wait for setup to finish."
        case .idle, .failed:
            break
        }
        if !installation.canScan {
            return "ClamAV isn't installed yet."
        }
        if needsTarget, scanTarget == nil {
            return "Choose something to scan first."
        }
        return scanReadinessIssue(for: backend)
    }

    /// macOS asks separately for Desktop, Documents and Downloads the first
    /// time they are read. Say so once, before the prompts appear mid-scan.
    /// Returns false if the user chose to set up Full Disk Access instead.
    func explainPrivacyPromptsIfNeeded() -> Bool {
        guard fullDiskAccessState != .granted,
              !defaults.bool(forKey: "privacyPromptsExplained") else {
            return true
        }
        defaults.set(true, forKey: "privacyPromptsExplained")
        let alert = NSAlert()
        alert.messageText = "macOS will ask for permission"
        alert.informativeText = "macOS will ask if ClamAV Studio can read your Desktop, Documents and Downloads. Choose Allow so they can be scanned.\n\nFull Disk Access covers all of those, plus Mail, Messages and app data."
        alert.addButton(withTitle: "Continue")
        alert.addButton(withTitle: "Open Full Disk Access Settings")
        if alert.runModal() == .alertSecondButtonReturn {
            openFullDiskAccessSettings()
            return false
        }
        return true
    }

    func confirmFullScanIfNeeded() -> Bool {
        let status = powerMonitor.current()
        guard status.isOnBattery else { return true }
        return confirm(
            title: "Run a Full Scan on battery?",
            button: "Start Full Scan",
            message: "It reads every file in your home folder and apps, and can take a long time. You may want to plug in first."
        )
    }

    // MARK: - Scope

    func makeScope(preset: ScanPreset, targets: [URL], recursive: Bool) -> ScanScope {
        let specs: [ScanTargetSpec]
        switch preset {
        case .quick:
            specs = ScanScope.quickScanTargets(
                home: homeURL,
                temporaryDirectory: URL(fileURLWithPath: NSTemporaryDirectory()),
                fileManager: fileManager
            )
        case .full:
            specs = ScanScope.fullScanTargets(home: homeURL, fileManager: fileManager)
        case .custom:
            specs = targets.map { ScanTargetSpec($0) }
        }

        var exclusions = ScanScope.defaultExclusions(
            appSupportDirectory: try? storage.supportDirectory(),
            databaseDirectory: installation.signatureDatabase ?? definitionReadiness.databaseDirectory
        )
        if !includeMediaLibraries {
            exclusions += ScanScope.mediaLibraryExclusions
        }
        exclusions += userExclusions

        // Something the user picked explicitly (a USB drive under /Volumes, a
        // Photos library) is scanned even if a default rule would skip it.
        if preset == .custom {
            let home = homeURL.path
            exclusions.removeAll { rule in
                specs.contains { spec in
                    var path = spec.url.path
                    while path.count > 1 {
                        if rule.matches(path: path, name: (path as NSString).lastPathComponent, home: home) {
                            return true
                        }
                        path = (path as NSString).deletingLastPathComponent
                    }
                    return false
                }
            }
        }

        return ScanScope(
            targets: specs,
            recursive: recursive,
            exclusions: exclusions,
            stayOnTargetVolume: true,
            skipCloudOnlyFiles: skipCloudOnlyFiles
        )
    }

    func rememberRecentTargets(_ urls: [URL]) {
        var updated = recentTargets
        for url in urls.reversed() {
            updated.removeAll { $0.path == url.path }
            updated.insert(url, at: 0)
        }
        recentTargets = Array(updated.prefix(8))
        defaults.set(recentTargets.map(\.path), forKey: DefaultsKey.recentTargets)
    }

    // MARK: - Running a scan

    func runScan(_ request: ScanRequest) {
        guard !workState.isBusy else { return }
        if let issue = scanReadinessIssue(for: request.backend) {
            fail(issue)
            return
        }

        workState = .scanning
        operationError = nil
        activeScanPreset = request.preset
        activeScanTargets = request.scope.targets.map(\.url)
        var live = LiveScanState(
            target: request.scope.primaryTarget,
            profile: request.profile,
            backend: request.backend,
            startedAt: Date()
        )
        live.preset = request.preset
        live.targets = request.scope.targets.map(\.url)
        live.priority = request.priority
        live.statusMessage = request.backend == .engine && engineState != .ready
            ? "Starting the engine…"
            : nil
        liveScan = live
        engineIdleTask?.cancel()

        if request.priority == .interactive {
            // Keep the Mac awake for a scan the user is waiting on.
            scanActivity = ProcessInfo.processInfo.beginActivity(
                options: [.userInitiated, .idleSystemSleepDisabled],
                reason: "Scanning for malware"
            )
        }

        let recorder = ScanProgressRecorder()
        scanRecorder = recorder
        startProgressPolling(recorder)

        addActivity("Started scanning: \(live.title), \(request.backend.displayName) (\(request.source)).", level: .note)
        notify(
            event: .scanStarted,
            title: "Scan started",
            body: "\(live.title)",
            route: .scanResults
        )

        scanTask = Task { [weak self] in
            guard let self else { return }
            var report: ScanReport
            switch request.backend {
            case .engine, .clamscan:
                report = await self.performScopedScan(request, recorder: recorder)
            case .yara, .clamdscan:
                report = await self.performLegacyScan(request, recorder: recorder)
            }
            self.finishScan(report, request: request, recorder: recorder)
        }
    }

    private func performScopedScan(_ request: ScanRequest, recorder: ScanProgressRecorder) async -> ScanReport {
        let scanRunner = ScanRunner(enumerator: FileEnumerator(home: homeURL.path))
        if request.backend == .engine, let engine = managedEngineInstance() {
            if await engine.state != .ready {
                engineState = .starting
            }
            let report = await scanRunner.run(
                scope: request.scope,
                engine: .managed(engine, workers: engineWorkerCount(for: request.priority)),
                preset: request.preset,
                recorder: recorder,
                priority: request.priority
            )
            engineState = await engine.state

            // If the engine itself could not start, fall back to clamscan so
            // the user still gets a scan.
            if report.outcome == .failed, report.summary.scannedFiles == nil,
               !recorder.isCancelled, let clamscan = installation.scanner {
                addActivity("The Fast Engine couldn't start (\(report.failureReason)), so this scan used ClamAV.", level: .warning)
                recorder.setStatus("Loading definitions…")
                return await scanRunner.run(
                    scope: request.scope,
                    engine: .clamscan(executable: clamscan, profile: .balanced, databasePath: installation.signatureDatabase, sizeLimit: scanSizeLimit),
                    preset: request.preset,
                    recorder: ScanProgressRecorderBridge.fresh(replacing: recorder, in: self),
                    priority: request.priority
                )
            }
            return report
        }

        guard let clamscan = installation.scanner else {
            return ScanReport(
                target: request.scope.primaryTarget, profile: request.profile, backend: .clamscan,
                startedAt: Date(), endedAt: Date(), terminationStatus: 2, findings: [],
                summary: ScanSummary(), transcript: "ClamAV wasn't found.",
                targets: request.scope.targets.map(\.url), preset: request.preset
            )
        }
        return await scanRunner.run(
            scope: request.scope,
            engine: .clamscan(executable: clamscan, profile: request.profile, databasePath: installation.signatureDatabase, sizeLimit: scanSizeLimit),
            preset: request.preset,
            recorder: recorder,
            priority: request.priority
        )
    }

    /// YARA and an external clamd keep their original single-target flow.
    private func performLegacyScan(_ request: ScanRequest, recorder: ScanProgressRecorder) async -> ScanReport {
        let target = request.scope.primaryTarget
        let startedAt = Date()
        let targetAccess = target.startAccessingSecurityScopedResource()
        let rulesURL = url(from: yaraRulesPath)
        let rulesAccess = request.backend == .yara ? (rulesURL?.startAccessingSecurityScopedResource() ?? false) : false
        defer {
            if targetAccess { target.stopAccessingSecurityScopedResource() }
            if rulesAccess { rulesURL?.stopAccessingSecurityScopedResource() }
        }

        let progress: @Sendable (ScanProgressEvent) -> Void = { event in
            switch event {
            case .output(let line):
                recorder.line(line)
            case .scannedFile(let path):
                recorder.scanned(path: path, size: 0)
            case .finding(let finding):
                recorder.found(finding)
            case .summary:
                break
            }
        }

        do {
            guard let executable = installation.executable(for: request.backend) else {
                throw ClamAVError.scannerUnavailable
            }
            var report: ScanReport
            if request.backend == .yara {
                guard let rulesURL else {
                    throw ClamAVError.commandFailed("Choose a YARA rule file or folder before scanning.")
                }
                recorder.setStatus("Checking the YARA rules…")
                let ruleFiles = try await service.validateYaraRules(source: rulesURL, executable: executable)
                recorder.setStatus("Scanning with \(counted(ruleFiles.count, "YARA rule file")).")
                report = try await service.scanYara(
                    target: target,
                    options: YaraScanOptions(ruleFiles: ruleFiles, recursive: request.scope.recursive),
                    executable: executable,
                    progressHandler: progress
                )
            } else {
                recorder.setStatus("Counting files…")
                let recursive = request.scope.recursive
                let count = await Task.detached { Self.estimatedFileCount(for: target, recursive: recursive) }.value
                if let count {
                    recorder.setDiscovered(files: count, bytes: 0)
                    recorder.finishDiscovery()
                }
                recorder.setStatus(nil)
                report = try await service.scanStreaming(
                    target: target,
                    options: ScanOptions(
                        profile: request.profile,
                        recursive: request.scope.recursive,
                        databasePath: installation.signatureDatabase,
                        clamdConfigPath: url(from: clamdConfigPath) ?? daemonReadiness.configurationPath,
                        streamCleanFiles: true
                    ),
                    scanner: executable,
                    backend: request.backend,
                    progressHandler: progress
                )
            }
            report.preset = request.preset
            report.targets = [target]
            return report
        } catch {
            return ScanReport(
                target: target, profile: request.profile, backend: request.backend,
                startedAt: startedAt, endedAt: Date(), terminationStatus: 2, findings: [],
                summary: ScanSummary(), transcript: error.localizedDescription,
                targets: [target], preset: request.preset
            )
        }
    }

    private func finishScan(_ finished: ScanReport, request: ScanRequest, recorder: ScanProgressRecorder) {
        var report = applyingLargeFileChoice(finished)
        report.source = request.source
        report.scheduleID = request.scheduleID
        if recorder.isCancelled || liveScan?.isCancelling == true {
            report.wasCancelled = true
        }

        if let scanActivity {
            ProcessInfo.processInfo.endActivity(scanActivity)
            self.scanActivity = nil
        }
        scanProgressTask?.cancel()
        scanProgressTask = nil
        scanRecorder = nil
        liveScan = nil
        scanTask = nil
        activeScanPreset = nil
        activeScanTargets = []
        workState = .idle

        insertReport(report)
        let title = report.displayTitle

        switch report.outcome {
        case .threatsFound:
            addActivity("\(title): \(report.resultSummaryText).", level: .warning)
            notify(event: .malware, title: "Threat found", body: scanNotificationBody(for: report), route: .scanResults)
        case .noThreatsFound:
            addActivity("\(title): \(report.resultSummaryText).", level: .success)
            notify(event: .scanCompleted, title: "No threats found", body: scanNotificationBody(for: report), route: .scanResults)
        case .incomplete:
            addActivity("\(title) missed some files: \(report.resultSummaryText).", level: .warning)
            notify(event: .failure, title: "Some files weren't checked", body: scanNotificationBody(for: report), route: .scanResults)
        case .failed:
            addActivity("\(title) failed: \(report.failureReason)", level: .failure)
            notify(event: .failure, title: "The scan couldn't run", body: report.failureReason, route: .scanResults)
        case .cancelled:
            addActivity("\(title) stopped after \(counted(report.summary.scannedFiles ?? 0, "file")).", level: .warning)
        }

        scheduleEngineIdleStop()
        runPendingWatchWork()
    }

    func insertReport(_ report: ScanReport) {
        let compactReport = report.persisted()
        reportStateRevision &+= 1
        reports.removeAll { $0.id == compactReport.id }
        reports.insert(compactReport, at: 0)
        reports = Array(reports.prefix(50))
        do {
            try storage.saveReport(compactReport)
            persistenceStatus = "Scan history saved."
        } catch {
            persistenceStatus = "Couldn't save scan history: \(error.localizedDescription)"
            addActivity(persistenceStatus, level: .failure)
        }
    }

    // MARK: - Progress

    /// The UI reads progress ten times a second instead of receiving an
    /// update for every scanned file.
    func startProgressPolling(_ recorder: ScanProgressRecorder) {
        scanProgressTask?.cancel()
        scanProgressTask = Task { @MainActor [weak self] in
            while !Task.isCancelled {
                self?.applyProgress(recorder.snapshot)
                try? await Task.sleep(nanoseconds: 100_000_000)
            }
        }
    }

    func applyProgress(_ snapshot: ScanProgressSnapshot) {
        guard var live = liveScan else { return }
        live.progress = snapshot
        live.currentFile = snapshot.currentPath
        live.scannedFileCount = snapshot.filesScanned
        live.estimatedFileCount = snapshot.discoveryFinished ? snapshot.filesDiscovered : nil
        live.findings = snapshot.findings
        live.transcriptLines = snapshot.recentLines
        if let status = snapshot.statusMessage {
            live.statusMessage = status
        } else if snapshot.filesScanned > 0 {
            live.statusMessage = nil
        }
        if live != liveScan {
            liveScan = live
        }
    }

    // MARK: - Engine lifecycle

    func engineWorkerCount(for priority: EnginePriority) -> Int {
        let cores = ProcessInfo.processInfo.activeProcessorCount
        return priority == .interactive ? max(cores, 2) : max(cores / 2, 1)
    }

    var engineKey: String? {
        guard let clamd = installation.daemon,
              let database = installation.signatureDatabase ?? definitionReadiness.databaseDirectory else {
            return nil
        }
        return clamd.path + "|" + database.path + "|" + engineSizeLimit.rawValue
    }

    func managedEngineInstance() -> ManagedClamdEngine? {
        guard let key = engineKey,
              let clamd = installation.daemon,
              let database = installation.signatureDatabase ?? definitionReadiness.databaseDirectory else {
            return nil
        }
        if let managedEngine, managedEngineKey == key {
            return managedEngine
        }
        if let old = managedEngine {
            Task { await old.stop() }
        }
        guard let directory = try? storage.engineDirectory() else { return nil }
        let engine = ManagedClamdEngine(
            daemonExecutable: clamd,
            configuration: ManagedClamdConfiguration(
                directory: directory,
                databaseDirectory: database,
                certsDirectory: definitionReadiness.certsDirectory,
                maxThreads: max(ProcessInfo.processInfo.activeProcessorCount, 2),
                sizeLimit: engineSizeLimit
            )
        )
        managedEngine = engine
        managedEngineKey = key
        return engine
    }

    /// Restarts the engine on next use if ClamAV moved or was reinstalled.
    func resetManagedEngineIfNeeded() {
        guard let managedEngine, managedEngineKey != engineKey else { return }
        self.managedEngine = nil
        managedEngineKey = nil
        engineState = .stopped
        Task { await managedEngine.stop() }
    }

    func reloadManagedEngineDefinitions() async {
        guard let managedEngine else { return }
        do {
            try await managedEngine.reloadDefinitions()
            if await managedEngine.state == .ready {
                addActivity("The Fast Engine is using the new definitions.", level: .success)
            }
        } catch {
            addActivity("The Fast Engine couldn't load the new definitions: \(error.localizedDescription)", level: .warning)
        }
    }

    var engineSocketPath: String? {
        guard let directory = try? storage.engineDirectory() else { return nil }
        return ManagedClamdConfiguration(directory: directory, databaseDirectory: directory, maxThreads: 1).socketPath
    }

    /// Unloads the engine after the configured idle time, unless watchers need it.
    func scheduleEngineIdleStop() {
        applyEngineSizeLimit()
        engineIdleTask?.cancel()
        guard let managedEngine,
              !folderWatchEnabled,
              !downloadsGuardEnabled,
              let seconds = engineKeepAlive.idleSeconds else {
            return
        }
        engineIdleTask = Task { [weak self] in
            if seconds > 0 {
                try? await Task.sleep(nanoseconds: UInt64(seconds * 1_000_000_000))
            }
            guard !Task.isCancelled, let self, self.workState != .scanning, self.quietScanCount == 0 else { return }
            await managedEngine.stop()
            self.engineState = .stopped
        }
    }

    /// Also applies to saved scans, so History and Home follow the choice.
    func setWarnsAboutLargeFiles(_ value: Bool) {
        warnsAboutLargeFiles = value
        saveSettings()
        reports = reports.map(applyingLargeFileChoice)
    }

    func applyingLargeFileChoice(_ report: ScanReport) -> ScanReport {
        var report = report
        report.warnsAboutLargeFiles = warnsAboutLargeFiles
        return report
    }

    func setScanSizeLimit(_ value: ScanSizeLimit) {
        scanSizeLimit = value
        saveSettings()
        applyEngineSizeLimit()
    }

    /// The engine reads its limits when it starts, so a new limit needs a new
    /// engine. Waits for running scans, which would lose theirs.
    private func applyEngineSizeLimit() {
        guard engineSizeLimit != scanSizeLimit, workState != .scanning, quietScanCount == 0 else { return }
        engineSizeLimit = scanSizeLimit
        resetManagedEngineIfNeeded()
    }

    func setEngineKeepAlive(_ value: EngineKeepAlive) {
        engineKeepAlive = value
        saveSettings()
        if value == .whileOpen {
            engineIdleTask?.cancel()
        } else {
            scheduleEngineIdleStop()
        }
    }

    /// Called when the app quits: the private engine must not outlive it.
    func shutdown() {
        managedEngine?.terminateNow()
        scanRecorder?.cancel()
    }

    // MARK: - Background (quiet) scans

    /// Why background work should wait right now, if anything.
    var backgroundDeferralReason: String? {
        guard pauseBackgroundScansOnBattery else { return nil }
        return powerMonitor.current().deferralReason
    }

    /// Scans a handful of changed files without taking over the UI. Only
    /// threats and engine failures are reported; clean results just update
    /// the status line, so history is not flooded.
    func runQuietScan(paths: [String], source: String, onFinish: @escaping (ScanReport) -> Void) {
        guard !paths.isEmpty else { return }
        guard let engine = managedEngineInstance(), definitionReadiness.canScanWithClamAV else {
            // No fast engine: scan the files as a normal background scan.
            if !workState.isBusy {
                let backend = presetBackend()
                runScan(ScanRequest(
                    scope: makeScope(preset: .custom, targets: paths.map { URL(fileURLWithPath: $0) }, recursive: false),
                    preset: .custom,
                    backend: backend,
                    profile: profileFor(backend),
                    source: source,
                    scheduleID: nil,
                    priority: .background
                ))
            }
            return
        }

        quietScanCount += 1
        engineIdleTask?.cancel()
        var scope = makeScope(preset: .custom, targets: paths.map { URL(fileURLWithPath: $0) }, recursive: false)
        scope.stayOnTargetVolume = true
        let workers = engineWorkerCount(for: .background)
        let home = homeURL.path
        Task { [weak self] in
            var report = await ScanRunner(enumerator: FileEnumerator(home: home)).run(
                scope: scope,
                engine: .managed(engine, workers: workers),
                preset: .custom,
                recorder: ScanProgressRecorder(),
                priority: .background
            )
            guard let self else { return }
            report = self.applyingLargeFileChoice(report)
            self.quietScanCount -= 1
            self.engineState = await engine.state
            self.scheduleEngineIdleStop()
            report.source = source
            switch report.outcome {
            case .threatsFound:
                self.insertReport(report)
                self.addActivity("\(source): found \(counted(report.malwareFindings.count, "threat")).", level: .warning)
                self.notify(event: .malware, title: "Threat found", body: self.scanNotificationBody(for: report), route: .scanResults)
            case .failed:
                self.insertReport(report)
                self.addActivity("\(source): the scan couldn't run. \(report.failureReason)", level: .failure)
            case .noThreatsFound, .incomplete, .cancelled:
                break
            }
            onFinish(report)
        }
    }
}

/// Swaps in a fresh recorder when a scan falls back to another engine, so the
/// progress bar restarts instead of mixing counts.
@MainActor
enum ScanProgressRecorderBridge {
    static func fresh(replacing old: ScanProgressRecorder, in model: AppModel) -> ScanProgressRecorder {
        let recorder = ScanProgressRecorder()
        if old.isCancelled { recorder.cancel() }
        model.scanRecorder = recorder
        model.startProgressPolling(recorder)
        return recorder
    }
}
