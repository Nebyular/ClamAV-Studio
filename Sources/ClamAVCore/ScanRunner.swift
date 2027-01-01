import Darwin
import Foundation

/// A point-in-time view of a running scan, cheap to copy for the UI.
public struct ScanProgressSnapshot: Equatable, Sendable {
    public var filesDiscovered: Int
    public var bytesDiscovered: Int64
    public var discoveryFinished: Bool
    public var filesScanned: Int
    public var bytesScanned: Int64
    public var currentPath: String?
    public var findings: [ThreatFinding]
    public var issues: Int
    public var recentLines: [String]
    public var statusMessage: String?

    public init(
        filesDiscovered: Int = 0,
        bytesDiscovered: Int64 = 0,
        discoveryFinished: Bool = false,
        filesScanned: Int = 0,
        bytesScanned: Int64 = 0,
        currentPath: String? = nil,
        findings: [ThreatFinding] = [],
        issues: Int = 0,
        recentLines: [String] = [],
        statusMessage: String? = nil
    ) {
        self.filesDiscovered = filesDiscovered
        self.bytesDiscovered = bytesDiscovered
        self.discoveryFinished = discoveryFinished
        self.filesScanned = filesScanned
        self.bytesScanned = bytesScanned
        self.currentPath = currentPath
        self.findings = findings
        self.issues = issues
        self.recentLines = recentLines
        self.statusMessage = statusMessage
    }

    /// 0...1 once the total is known, otherwise nil (indeterminate).
    public var fractionComplete: Double? {
        guard discoveryFinished, filesDiscovered > 0 else { return nil }
        return min(Double(filesScanned) / Double(filesDiscovered), 1)
    }

    /// Estimated seconds remaining, from the byte throughput so far.
    public func estimatedSecondsRemaining(elapsed: TimeInterval) -> TimeInterval? {
        guard discoveryFinished, elapsed > 5, bytesScanned > 0, bytesDiscovered > bytesScanned else { return nil }
        let rate = Double(bytesScanned) / elapsed
        guard rate > 0 else { return nil }
        return Double(bytesDiscovered - bytesScanned) / rate
    }
}

/// Thread-safe progress shared between scanner threads and the UI, which
/// polls `snapshot` at a fixed rate instead of receiving one event per file.
public final class ScanProgressRecorder: @unchecked Sendable {
    private let lock = NSLock()
    private var state = ScanProgressSnapshot()
    private var cancelled = false
    private let allowed: AllowedFiles

    /// Detections in `allowed` files are never shown as threats.
    public init(allowed: AllowedFiles = AllowedFiles()) {
        self.allowed = allowed
    }

    public var snapshot: ScanProgressSnapshot {
        lock.lock(); defer { lock.unlock() }
        return state
    }

    public var isCancelled: Bool {
        lock.lock(); defer { lock.unlock() }
        return cancelled
    }

    public func cancel() {
        lock.lock(); cancelled = true; lock.unlock()
    }

    public func setStatus(_ message: String?) {
        lock.lock(); state.statusMessage = message; lock.unlock()
    }

    public func discovered(_ file: EnumeratedFile) {
        lock.lock()
        state.filesDiscovered += 1
        state.bytesDiscovered += file.size
        lock.unlock()
    }

    public func setDiscovered(files: Int, bytes: Int64) {
        lock.lock()
        state.filesDiscovered = files
        state.bytesDiscovered = bytes
        lock.unlock()
    }

    public func finishDiscovery() {
        lock.lock(); state.discoveryFinished = true; lock.unlock()
    }

    public func scanned(path: String, size: Int64) {
        lock.lock()
        state.filesScanned += 1
        state.bytesScanned += size
        state.currentPath = path
        lock.unlock()
    }

    public func found(_ finding: ThreatFinding) {
        guard !allowed.contains(path: finding.filePath) else { return }
        lock.lock()
        if !state.findings.contains(where: { $0.filePath == finding.filePath && $0.signature == finding.signature }) {
            state.findings.append(finding)
        }
        appendLineUnlocked(finding.rawLine)
        lock.unlock()
    }

    public func issue(_ line: String) {
        lock.lock()
        state.issues += 1
        appendLineUnlocked(line)
        lock.unlock()
    }

    public func line(_ text: String) {
        lock.lock(); appendLineUnlocked(text); lock.unlock()
    }

    private func appendLineUnlocked(_ text: String) {
        state.recentLines.append(text)
        if state.recentLines.count > 400 {
            state.recentLines.removeFirst(state.recentLines.count - 400)
        }
    }
}

/// Which engine a scan runs on.
public enum ScanEngine: Sendable {
    /// ClamAV Studio's own clamd, reached over its socket with descriptor passing.
    case managed(ManagedClamdEngine, workers: Int)
    /// A one-off clamscan process over an explicit file list.
    case clamscan(executable: URL, databasePath: URL?, sizeLimit: ScanSizeLimit = .standard, detectsUnwantedApps: Bool = false)
    /// A clamd that is already running, such as the app's engine when a
    /// background schedule fires while ClamAV Studio is open.
    case socket(path: String, workers: Int)
}

/// Runs a `ScanScope` on a `ScanEngine` and produces a `ScanReport`.
public struct ScanRunner: Sendable {
    public var enumerator: FileEnumerator
    public var runner: CommandRunning

    public init(enumerator: FileEnumerator = FileEnumerator(), runner: CommandRunning = ProcessCommandRunner()) {
        self.enumerator = enumerator
        self.runner = runner
    }

    public func run(
        scope: ScanScope,
        engine: ScanEngine,
        preset: ScanPreset,
        recorder: ScanProgressRecorder,
        priority: EnginePriority = .interactive,
        resume: ScanResumePoint? = nil
    ) async -> ScanReport {
        let startedAt = Date()
        switch engine {
        case .managed(let engine, let workers):
            return await runManaged(
                scope: scope,
                engine: engine,
                workers: workers,
                preset: preset,
                recorder: recorder,
                priority: priority,
                resume: resume,
                startedAt: startedAt
            )
        case .socket(let path, let workers):
            let client = ClamdClient(socketPath: path)
            guard client.ping() else {
                return failureReport(scope: scope, preset: preset, startedAt: startedAt, message: "The engine isn't running.")
            }
            return await runOnClient(
                client,
                scope: scope,
                workers: workers,
                preset: preset,
                recorder: recorder,
                priority: priority,
                resume: resume,
                startedAt: startedAt
            )
        case .clamscan(let executable, let databasePath, let sizeLimit, let detectsUnwantedApps):
            return await runClamscan(
                scope: scope,
                executable: executable,
                databasePath: databasePath,
                sizeLimit: sizeLimit,
                detectsUnwantedApps: detectsUnwantedApps,
                resume: resume,
                preset: preset,
                recorder: recorder,
                priority: priority,
                startedAt: startedAt
            )
        }
    }

    // MARK: - Managed clamd

    private func runManaged(
        scope: ScanScope,
        engine: ManagedClamdEngine,
        workers: Int,
        preset: ScanPreset,
        recorder: ScanProgressRecorder,
        priority: EnginePriority,
        resume: ScanResumePoint?,
        startedAt: Date
    ) async -> ScanReport {
        do {
            recorder.setStatus("Starting the engine…")
            try await engine.ensureRunning()
            await engine.setPriority(priority)
        } catch {
            return failureReport(scope: scope, preset: preset, startedAt: startedAt, message: error.localizedDescription)
        }
        let client = await engine.client
        recorder.setStatus(nil)
        return await runOnClient(
            client,
            scope: scope,
            workers: workers,
            preset: preset,
            recorder: recorder,
            priority: priority,
            resume: resume,
            startedAt: startedAt
        )
    }

    private func runOnClient(
        _ client: ClamdClient,
        scope: ScanScope,
        workers: Int,
        preset: ScanPreset,
        recorder: ScanProgressRecorder,
        priority: EnginePriority,
        resume: ScanResumePoint?,
        startedAt: Date
    ) async -> ScanReport {
        let queue = BlockingFileQueue()
        let collector = ScanResultCollector()
        let enumerator = self.enumerator
        let workerCount = max(workers, 1)

        let coverage: ScanCoverage = await withTaskCancellationHandler {
            await withCheckedContinuation { (continuation: CheckedContinuation<ScanCoverage, Never>) in
                let group = DispatchGroup()
                let qos: DispatchQoS.QoSClass = priority == .interactive ? .userInitiated : .utility

                for _ in 0..<workerCount {
                    group.enter()
                    DispatchQueue.global(qos: qos).async {
                        defer { group.leave() }
                        while let file = queue.next() {
                            if recorder.isCancelled || collector.engineFailure != nil { break }
                            Self.scan(file: file, client: client, recorder: recorder, collector: collector, home: enumerator.home, resume: resume)
                        }
                    }
                }

                DispatchQueue.global(qos: qos).async {
                    var alreadyChecked = 0
                    var coverage = enumerator.enumerate(
                        scope,
                        shouldStop: { recorder.isCancelled || collector.engineFailure != nil }
                    ) { file in
                        if resume?.contains(file) == true {
                            alreadyChecked += 1
                            return
                        }
                        recorder.discovered(file)
                        queue.push(file)
                    }
                    if alreadyChecked > 0 { coverage.alreadyCheckedCount = alreadyChecked }
                    let finished = coverage
                    recorder.finishDiscovery()
                    queue.finish()
                    group.notify(queue: .global()) {
                        continuation.resume(returning: finished)
                    }
                }
            }
        } onCancel: {
            recorder.cancel()
            queue.cancel()
        }

        var finalCoverage = coverage
        for item in collector.unreadable {
            finalCoverage.recordUnreadable(item)
        }

        let snapshot = recorder.snapshot
        let endedAt = Date()
        let findings = collector.findings
        let malwareCount = findings.filter { $0.effectiveKind == .malware }.count
        let engineFailure = collector.engineFailure

        var transcript = collector.lines
        transcript.append("")
        transcript.append("----------- SCAN SUMMARY -----------")
        transcript.append("Engine: ClamAV Studio engine (clamd, \(workerCount) workers)")
        transcript.append("Scanned files: \(snapshot.filesScanned)")
        transcript.append("Infected files: \(malwareCount)")
        transcript.append("Total errors: \(collector.errorCount + finalCoverage.unreadableCount)")
        if let engineFailure {
            transcript.append("Engine failure: \(engineFailure)")
        }

        return ScanReport(
            target: scope.primaryTarget,
            backend: .engine,
            startedAt: startedAt,
            endedAt: endedAt,
            terminationStatus: engineFailure != nil ? 2 : (malwareCount > 0 ? 1 : 0),
            findings: findings,
            summary: ScanSummary(
                scannedFiles: snapshot.filesScanned,
                infectedFiles: malwareCount,
                totalErrors: collector.errorCount + finalCoverage.unreadableCount,
                dataScanned: ByteCountFormatter.string(fromByteCount: snapshot.bytesScanned, countStyle: .file),
                elapsedSeconds: endedAt.timeIntervalSince(startedAt)
            ),
            transcript: transcript.joined(separator: "\n"),
            targets: scope.targets.map(\.url),
            preset: preset,
            coverage: finalCoverage,
            wasCancelled: recorder.isCancelled ? true : nil
        )
    }

    private static func scan(
        file: EnumeratedFile,
        client: ClamdClient,
        recorder: ScanProgressRecorder,
        collector: ScanResultCollector,
        home: String,
        resume: ScanResumePoint?
    ) {
        let fd = Darwin.open(file.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
        guard fd >= 0 else {
            let reason = UnreadableReason.classify(errno: errno, path: file.path, home: home)
            collector.addUnreadable(UnreadableItem(path: file.path, reason: reason))
            recorder.issue("\(file.path): \(reason.displayText)")
            return
        }
        defer { Darwin.close(fd) }
        // O_NONBLOCK only guards the open against FIFOs; scanning reads normally.
        _ = fcntl(fd, F_SETFL, 0)

        do {
            switch try client.scan(fileDescriptor: fd, isCancelled: { recorder.isCancelled }) {
            case .clean:
                resume?.record(file)
            case .found(let signature):
                let finding = ThreatFinding(
                    filePath: file.path,
                    signature: signature,
                    rawLine: "\(file.path): \(signature) FOUND"
                )
                collector.addFinding(finding)
                recorder.found(finding)
            case .error(let message):
                collector.addError(path: file.path, message: message)
                recorder.issue("\(file.path): \(message) ERROR")
            }
            recorder.scanned(path: file.path, size: file.size)
        } catch is CancellationError {
            return
        } catch {
            // A transport failure means the engine itself is gone.
            collector.setEngineFailure(error.localizedDescription)
        }
    }

    // MARK: - clamscan over a file list

    private func runClamscan(
        scope: ScanScope,
        executable: URL,
        databasePath: URL?,
        sizeLimit: ScanSizeLimit,
        detectsUnwantedApps: Bool,
        resume: ScanResumePoint?,
        preset: ScanPreset,
        recorder: ScanProgressRecorder,
        priority: EnginePriority,
        startedAt: Date
    ) async -> ScanReport {
        recorder.setStatus("Finding files to scan…")
        let enumerator = self.enumerator
        let listURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("ClamAV Studio", isDirectory: true)
            .appendingPathComponent("filelist-\(UUID().uuidString).txt")

        let prepared: (coverage: ScanCoverage, files: [String: EnumeratedFile])? = await Task.detached(priority: .userInitiated) {
            try? FileManager.default.createDirectory(
                at: listURL.deletingLastPathComponent(),
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700]
            )
            guard FileManager.default.createFile(atPath: listURL.path, contents: nil, attributes: [.posixPermissions: 0o600]),
                  let handle = FileHandle(forWritingAtPath: listURL.path) else {
                return nil
            }
            defer { try? handle.close() }
            var files: [String: EnumeratedFile] = [:]
            var buffer = Data()
            var alreadyChecked = 0
            var coverage = enumerator.enumerate(scope, shouldStop: { recorder.isCancelled }) { file in
                if resume?.contains(file) == true {
                    alreadyChecked += 1
                    return
                }
                recorder.discovered(file)
                files[file.path] = file
                buffer.append(contentsOf: Array(file.path.utf8))
                buffer.append(0x0A)
                if buffer.count > 262_144 {
                    handle.write(buffer)
                    buffer.removeAll(keepingCapacity: true)
                }
            }
            handle.write(buffer)
            if alreadyChecked > 0 { coverage.alreadyCheckedCount = alreadyChecked }
            return (coverage, files)
        }.value
        recorder.finishDiscovery()
        defer { try? FileManager.default.removeItem(at: listURL) }

        guard let prepared else {
            return failureReport(scope: scope, preset: preset, startedAt: startedAt, message: "Couldn't list the files to scan.")
        }
        if recorder.isCancelled {
            return cancelledReport(scope: scope, preset: preset, startedAt: startedAt, coverage: prepared.coverage, backend: .clamscan)
        }
        if prepared.files.isEmpty {
            return emptyReport(scope: scope, preset: preset, startedAt: startedAt, coverage: prepared.coverage, backend: .clamscan)
        }

        recorder.setStatus("Loading ClamAV signatures…")
        let options = ScanOptions(
            recursive: false,
            databasePath: databasePath,
            streamCleanFiles: true,
            fileListPath: listURL,
            sizeLimit: sizeLimit,
            detectsUnwantedApps: detectsUnwantedApps
        )
        let progress = ClamscanLineRouter(recorder: recorder, files: prepared.files, home: enumerator.home, resume: resume)
        let result: CommandResult
        do {
            result = try await withTaskCancellationHandler {
                try await runner.runStreaming(
                    executable: executable,
                    arguments: options.clamscanArguments(target: scope.primaryTarget),
                    qualityOfService: priority == .interactive ? .userInitiated : .utility
                ) { line in
                    progress.consume(line.text)
                }
            } onCancel: {
                recorder.cancel()
            }
        } catch {
            return failureReport(scope: scope, preset: preset, startedAt: startedAt, message: error.localizedDescription)
        }

        let endedAt = Date()
        let parsed = ClamAVService.parseClamscanTranscript(result.transcript)
        let findings = (progress.findings + parsed.findings).uniqued(by: \.rawLine)
        var summary = progress.summary.merging(parsed.summary)
        summary.elapsedSeconds = endedAt.timeIntervalSince(startedAt)
        var coverage = prepared.coverage
        // Left empty when clamscan printed no summary: that's how a scan that
        // never ran is told apart from a clean one.
        let errors = coverage.record(progress.readErrors, reportedErrors: summary.totalErrors)
        if summary.scannedFiles != nil {
            summary.totalErrors = errors
        }

        return ScanReport(
            target: scope.primaryTarget,
            backend: .clamscan,
            startedAt: startedAt,
            endedAt: endedAt,
            terminationStatus: result.terminationStatus,
            findings: findings,
            summary: summary,
            transcript: result.transcript,
            transcriptWasTruncated: result.transcriptWasTruncated,
            targets: scope.targets.map(\.url),
            preset: preset,
            coverage: coverage,
            wasCancelled: recorder.isCancelled ? true : nil
        )
    }

    // MARK: - Reports for early exits

    private func failureReport(scope: ScanScope, preset: ScanPreset, startedAt: Date, message: String) -> ScanReport {
        ScanReport(
            target: scope.primaryTarget,
            backend: .engine,
            startedAt: startedAt,
            endedAt: Date(),
            terminationStatus: 2,
            findings: [],
            summary: ScanSummary(),
            transcript: message,
            targets: scope.targets.map(\.url),
            preset: preset
        )
    }

    private func cancelledReport(scope: ScanScope, preset: ScanPreset, startedAt: Date, coverage: ScanCoverage, backend: ScanBackend) -> ScanReport {
        ScanReport(
            target: scope.primaryTarget,
            backend: backend,
            startedAt: startedAt,
            endedAt: Date(),
            terminationStatus: 0,
            findings: [],
            summary: ScanSummary(scannedFiles: 0, infectedFiles: 0, totalErrors: 0),
            transcript: "Scan stopped before files were checked.",
            targets: scope.targets.map(\.url),
            preset: preset,
            coverage: coverage,
            wasCancelled: true
        )
    }

    private func emptyReport(scope: ScanScope, preset: ScanPreset, startedAt: Date, coverage: ScanCoverage, backend: ScanBackend) -> ScanReport {
        ScanReport(
            target: scope.primaryTarget,
            backend: backend,
            startedAt: startedAt,
            endedAt: Date(),
            terminationStatus: 0,
            findings: [],
            summary: ScanSummary(scannedFiles: 0, infectedFiles: 0, totalErrors: coverage.unreadableCount),
            transcript: "No files needed scanning.",
            targets: scope.targets.map(\.url),
            preset: preset,
            coverage: coverage
        )
    }
}

// MARK: - Helpers

/// A simple blocking FIFO feeding scanner threads from the enumerator thread.
final class BlockingFileQueue: @unchecked Sendable {
    private let condition = NSCondition()
    private var items: [EnumeratedFile] = []
    private var head = 0
    private var finished = false
    private var cancelled = false

    func push(_ file: EnumeratedFile) {
        condition.lock()
        items.append(file)
        condition.signal()
        condition.unlock()
    }

    func finish() {
        condition.lock()
        finished = true
        condition.broadcast()
        condition.unlock()
    }

    func cancel() {
        condition.lock()
        cancelled = true
        condition.broadcast()
        condition.unlock()
    }

    func next() -> EnumeratedFile? {
        condition.lock()
        defer { condition.unlock() }
        while head >= items.count && !finished && !cancelled {
            condition.wait()
        }
        if cancelled || head >= items.count {
            return nil
        }
        let item = items[head]
        head += 1
        if head > 4_096, head * 2 > items.count {
            items.removeFirst(head)
            head = 0
        }
        return item
    }
}

final class ScanResultCollector: @unchecked Sendable {
    private let lock = NSLock()
    private var storedFindings: [ThreatFinding] = []
    private var storedUnreadable: [UnreadableItem] = []
    private var storedLines: [String] = []
    private var storedErrorCount = 0
    private var storedEngineFailure: String?

    var findings: [ThreatFinding] { lock.lock(); defer { lock.unlock() }; return storedFindings }
    var unreadable: [UnreadableItem] { lock.lock(); defer { lock.unlock() }; return storedUnreadable }
    var lines: [String] { lock.lock(); defer { lock.unlock() }; return storedLines }
    var errorCount: Int { lock.lock(); defer { lock.unlock() }; return storedErrorCount }
    var engineFailure: String? { lock.lock(); defer { lock.unlock() }; return storedEngineFailure }

    func addFinding(_ finding: ThreatFinding) {
        lock.lock()
        storedFindings.append(finding)
        if storedLines.count < 5_000 { storedLines.append(finding.rawLine) }
        lock.unlock()
    }

    func addUnreadable(_ item: UnreadableItem) {
        lock.lock()
        storedUnreadable.append(item)
        lock.unlock()
    }

    func addError(path: String, message: String) {
        lock.lock()
        storedErrorCount += 1
        if storedLines.count < 5_000 { storedLines.append("\(path): \(message) ERROR") }
        lock.unlock()
    }

    func setEngineFailure(_ message: String) {
        lock.lock()
        if storedEngineFailure == nil { storedEngineFailure = message }
        lock.unlock()
    }
}

/// Routes clamscan's verbose output into the shared recorder.
final class ClamscanLineRouter: @unchecked Sendable {
    private let lock = NSLock()
    private let recorder: ScanProgressRecorder
    private let files: [String: EnumeratedFile]
    private let resume: ScanResumePoint?
    private var storedFindings: [ThreatFinding] = []
    private var storedSummary = ScanSummary()
    private let home: String
    private var storedReadErrors: [ScannerReadError] = []

    init(recorder: ScanProgressRecorder, files: [String: EnumeratedFile], home: String, resume: ScanResumePoint?) {
        self.resume = resume
        self.home = home
        self.recorder = recorder
        self.files = files
    }

    var findings: [ThreatFinding] { lock.lock(); defer { lock.unlock() }; return storedFindings }
    var summary: ScanSummary { lock.lock(); defer { lock.unlock() }; return storedSummary }
    var readErrors: [ScannerReadError] { lock.lock(); defer { lock.unlock() }; return storedReadErrors }

    func consume(_ raw: String) {
        let line = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !line.isEmpty, !line.hasPrefix("Scanning ") else { return }

        if let finding = ClamAVService.parseFinding(from: line) {
            lock.lock(); storedFindings.append(finding); lock.unlock()
            recorder.found(finding)
            recorder.scanned(path: finding.filePath, size: files[finding.filePath]?.size ?? 0)
            return
        }
        if let path = ClamAVService.parseScannedFile(from: line) {
            recorder.scanned(path: path, size: files[path]?.size ?? 0)
            if let file = files[path] { resume?.record(file) }
            return
        }
        if line.localizedCaseInsensitiveContains("Virus(es) detected") {
            // clamscan's companion line for a detection; the FOUND line carries the result.
            return
        }
        if let error = ScannerReadError.parse(line, home: home) {
            lock.lock(); storedReadErrors.append(error); lock.unlock()
            recorder.issue("\(error.item.path): \(error.item.message ?? error.item.reason.displayText)")
            return
        }
        if let (key, value) = ClamAVService.splitSummaryLine(line) {
            lock.lock(); ClamAVService.applySummaryValue(value, for: key, to: &storedSummary); lock.unlock()
        }
        recorder.line(line)
    }
}
