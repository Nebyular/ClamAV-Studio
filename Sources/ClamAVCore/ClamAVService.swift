import Foundation

public struct ClamAVService {
    private let runner: CommandRunning
    private let fileManager: FileManager

    public init(
        runner: CommandRunning = ProcessCommandRunner(),
        fileManager: FileManager = .default
    ) {
        self.runner = runner
        self.fileManager = fileManager
    }

    public func detectInstallation(
        scannerOverride: URL? = nil,
        daemonOverride: URL? = nil,
        updaterOverride: URL? = nil,
        yaraOverride: URL? = nil,
        databaseOverride: URL? = nil
    ) async -> ClamAVInstallation {
        let scanner = executableOverride(scannerOverride) ?? firstExecutable(named: "clamscan")
        let daemon = executableOverride(daemonOverride) ?? firstExecutable(named: "clamd")
        let updater = executableOverride(updaterOverride) ?? firstExecutable(named: "freshclam")
        let yara = executableOverride(yaraOverride) ?? firstExecutable(named: "yara")
        let database = existingDirectory(databaseOverride) ?? firstDirectory(in: Self.databaseSearchPaths)

        // The probes are independent, so run them side by side.
        async let scannerVersion = optionalVersion(for: scanner)
        async let yaraVersion = optionalVersion(for: yara)
        let detectedVersionDescription = await scannerVersion
        let detectedYaraVersionDescription = await yaraVersion

        return ClamAVInstallation(
            scanner: scanner,
            daemon: daemon,
            updater: updater,
            yara: yara,
            signatureDatabase: database,
            versionDescription: detectedVersionDescription,
            yaraVersionDescription: detectedYaraVersionDescription
        )
    }

    public func detectPackageManagers() async -> [PackageManagerInstallation] {
        var installations: [PackageManagerInstallation] = []

        if let brew = firstExecutable(named: "brew") {
            installations.append(PackageManagerInstallation(
                kind: .homebrew,
                executable: brew,
                versionDescription: try? await versionDescription(for: brew)
            ))
        }

        if let port = firstExecutable(named: "port") {
            installations.append(PackageManagerInstallation(
                kind: .macPorts,
                executable: port,
                versionDescription: try? await versionDescription(for: port)
            ))
        }

        return installations
    }

    public func engineUpdatePlans(
        for installation: ClamAVInstallation? = nil
    ) async -> [EngineUpdatePlan] {
        let managers = await detectPackageManagers()
        let installedExecutable = installation?.scanner
            ?? installation?.daemon
            ?? installation?.updater
        let applicableManagers = installedExecutable.map { executable in
            managers.filter { packageManagerOwns(executable, manager: $0) }
        } ?? managers

        return applicableManagers.map { packageManager in
            switch packageManager.kind {
            case .homebrew:
                return EngineUpdatePlan(
                    packageManager: packageManager,
                    previewArguments: ["outdated", "clamav"],
                    updateArguments: ["upgrade", "clamav"]
                )
            case .macPorts:
                return EngineUpdatePlan(
                    packageManager: packageManager,
                    previewArguments: ["outdated", "clamav"],
                    updateArguments: ["upgrade", "clamav"]
                )
            }
        }
    }

    public func previewEngineUpdate(
        plan: EngineUpdatePlan,
        outputHandler: @escaping @Sendable (String) -> Void
    ) async throws -> CommandResult {
        try await runner.runStreaming(
            executable: plan.packageManager.executable,
            arguments: plan.previewArguments
        ) { line in
            outputHandler(line.text)
        }
    }

    public func updateEngine(
        plan: EngineUpdatePlan,
        outputHandler: @escaping @Sendable (String) -> Void
    ) async throws -> EngineUpdateReport {
        let startedAt = Date()
        let result = try await runner.runStreaming(
            executable: plan.packageManager.executable,
            arguments: plan.updateArguments
        ) { line in
            outputHandler(line.text)
        }
        let endedAt = Date()

        return EngineUpdateReport(
            startedAt: startedAt,
            endedAt: endedAt,
            plan: plan,
            terminationStatus: result.terminationStatus,
            transcript: result.transcript
        )
    }

    public func installClamAV(
        packageManager: PackageManagerInstallation,
        outputHandler: @escaping @Sendable (String) -> Void
    ) async throws -> CommandResult {
        let arguments: [String]
        switch packageManager.kind {
        case .homebrew:
            arguments = ["install", "clamav"]
        case .macPorts:
            arguments = ["install", "clamav"]
        }

        return try await runner.runStreaming(
            executable: packageManager.executable,
            arguments: arguments
        ) { line in
            outputHandler(line.text)
        }
    }

    public func scanYara(
        target: URL,
        options: YaraScanOptions,
        executable: URL,
        progressHandler: @escaping @Sendable (ScanProgressEvent) -> Void
    ) async throws -> ScanReport {
        guard fileManager.isExecutableFile(atPath: executable.path) else {
            throw ClamAVError.scannerUnavailable
        }

        let startedAt = Date()
        let progressState = LockedYaraProgressState(progressHandler: progressHandler)
        let result = try await runner.runStreaming(
            executable: executable,
            arguments: options.arguments(target: target)
        ) { line in
            progressState.consume(line.text)
        }
        let endedAt = Date()
        let parsedFindings = Self.parseYaraTranscript(result.transcript)
        let findings = (progressState.findings + parsedFindings).uniqued(by: \.rawLine)
        // YARA exits with 1 when its only file couldn't be opened.
        var coverage = ScanCoverage()
        let readErrors = Self.readErrors(in: result.transcript)
        let otherErrors = result.transcript.components(separatedBy: .newlines)
            .filter { $0.hasPrefix("error") }.count - readErrors.count
        let terminationStatus = result.terminationStatus == 1 && !readErrors.isEmpty && otherErrors <= 0
            ? 0
            : result.terminationStatus
        let summary = ScanSummary(
            scannedFiles: nil,
            infectedFiles: findings.count,
            totalErrors: coverage.record(readErrors, reportedErrors: terminationStatus > 1 ? 1 : 0),
            elapsedSeconds: endedAt.timeIntervalSince(startedAt)
        )

        return ScanReport(
            target: target,
            backend: .yara,
            startedAt: startedAt,
            endedAt: endedAt,
            terminationStatus: terminationStatus,
            findings: findings,
            summary: summary,
            transcript: result.transcript,
            transcriptWasTruncated: result.transcriptWasTruncated,
            coverage: readErrors.isEmpty ? nil : coverage
        )
    }

    public func resolveYaraRuleFiles(source: URL) throws -> [URL] {
        var isDirectory: ObjCBool = false
        guard fileManager.fileExists(atPath: source.path, isDirectory: &isDirectory) else {
            throw ClamAVError.commandFailed("The selected YARA rule source no longer exists.")
        }

        if !isDirectory.boolValue {
            guard Self.yaraRuleExtensions.contains(source.pathExtension.lowercased()) else {
                throw ClamAVError.commandFailed("Choose a .yar or .yara rule file.")
            }
            return [source]
        }

        guard let enumerator = fileManager.enumerator(
            at: source,
            includingPropertiesForKeys: [.isRegularFileKey],
            options: [.skipsHiddenFiles, .skipsPackageDescendants]
        ) else {
            throw ClamAVError.commandFailed("Couldn't read the YARA rules folder.")
        }

        let files = enumerator.compactMap { item -> URL? in
            guard let url = item as? URL else { return nil }
            guard Self.yaraRuleExtensions.contains(url.pathExtension.lowercased()) else { return nil }
            let values = try? url.resourceValues(forKeys: [.isRegularFileKey])
            return values?.isRegularFile == true ? url : nil
        }
        .sorted { $0.path.localizedStandardCompare($1.path) == .orderedAscending }

        guard !files.isEmpty else {
            throw ClamAVError.commandFailed("No .yar or .yara files were found in the selected folder.")
        }
        return files
    }

    public func validateYaraRules(source: URL, executable: URL) async throws -> [URL] {
        guard fileManager.isExecutableFile(atPath: executable.path) else {
            throw ClamAVError.scannerUnavailable
        }

        let ruleFiles = try resolveYaraRuleFiles(source: source)
        let probeDirectory = fileManager.temporaryDirectory
            .appendingPathComponent("ClamAV Studio", isDirectory: true)
            .appendingPathComponent("YARAProbe", isDirectory: true)
        try fileManager.createDirectory(at: probeDirectory, withIntermediateDirectories: true)
        let probe = probeDirectory.appendingPathComponent("\(UUID().uuidString).empty")
        try Data().write(to: probe, options: .atomic)
        defer { try? fileManager.removeItem(at: probe) }

        let result = try await runner.run(
            executable: executable,
            arguments: ruleFiles.map(\.path) + [probe.path]
        )
        guard result.terminationStatus == 0 else {
            throw ClamAVError.commandFailed(
                "YARA couldn't load the rules: \(ScanReport.diagnosticMessage(from: result.transcript))"
            )
        }
        return ruleFiles
    }

    public func updateDefinitions(
        updater: URL,
        database: URL? = nil,
        generatedConfigDirectory: URL? = nil
    ) async throws -> DefinitionUpdateReport {
        guard fileManager.isExecutableFile(atPath: updater.path) else {
            throw ClamAVError.updaterUnavailable
        }

        let readiness = definitionReadiness(updater: updater, database: database)
        guard let databaseDirectory = readiness.databaseDirectory else {
            throw ClamAVError.commandFailed("The malware definitions folder wasn't found.")
        }

        let configurationPath: URL?
        let usedGeneratedConfiguration: Bool
        if readiness.configurationState == .ready, let path = readiness.configurationPath {
            configurationPath = path
            usedGeneratedConfiguration = false
        } else {
            let directory = generatedConfigDirectory ?? fileManager.temporaryDirectory
                .appendingPathComponent("ClamAV Studio", isDirectory: true)
            configurationPath = try writeGeneratedFreshclamConfiguration(in: directory)
            usedGeneratedConfiguration = true
        }

        var arguments = [
            "--stdout",
            "--show-progress",
            "--datadir=\(databaseDirectory.path)"
        ]

        if let configurationPath {
            arguments.append("--config-file=\(configurationPath.path)")
        }

        let startedAt = Date()
        let result = try await runner.run(executable: updater, arguments: arguments)
        let endedAt = Date()

        return DefinitionUpdateReport(
            startedAt: startedAt,
            endedAt: endedAt,
            terminationStatus: result.terminationStatus,
            transcript: result.transcript,
            configurationPath: configurationPath,
            usedGeneratedConfiguration: usedGeneratedConfiguration
        )
    }

    public func definitionReadiness(updater: URL?, database: URL?) -> DefinitionReadiness {
        let layout = updater.flatMap(freshclamLayout(for:))
        let databaseDirectory = existingDirectory(database) ?? firstDirectory(in: Self.databaseSearchPaths)
        let signatureMetadata = databaseDirectory.map(signatureDatabaseMetadata(in:)) ?? []
        let signatureFiles = signatureMetadata.map(\.name)
        let latestUpdateAt = signatureMetadata.compactMap(\.modifiedAt).max()
        let databaseState: SignatureDatabaseState
        if databaseDirectory == nil {
            databaseState = .unavailable
        } else if signatureFiles.isEmpty {
            databaseState = .empty
        } else {
            databaseState = .ready
        }

        let configurationState = freshclamConfigurationState(for: layout)
        var issues: [String] = []

        switch configurationState {
        case .unavailable:
            issues.append("freshclam wasn't found.")
        case .missing:
            issues.append("freshclam.conf is missing.")
        case .sampleOnly:
            issues.append("freshclam.conf hasn't been created yet.")
        case .exampleTemplate:
            issues.append("freshclam.conf hasn't been set up yet.")
        case .ready:
            break
        }

        switch databaseState {
        case .unavailable:
            issues.append("Malware definitions haven't been downloaded yet.")
        case .empty:
            issues.append("Malware definitions haven't been downloaded yet.")
        case .ready:
            break
        }

        return DefinitionReadiness(
            configurationState: configurationState,
            configurationPath: layout?.configuration,
            sampleConfigurationPath: layout?.sampleConfiguration,
            certsDirectory: layout?.certsDirectory,
            databaseState: databaseState,
            databaseDirectory: databaseDirectory,
            signatureFiles: signatureFiles,
            latestUpdateAt: latestUpdateAt,
            issues: issues
        )
    }

    public static func parseClamscanTranscript(_ transcript: String) -> (findings: [ThreatFinding], summary: ScanSummary) {
        var findings: [ThreatFinding] = []
        var summary = ScanSummary()

        for rawLine in transcript.components(separatedBy: .newlines) {
            let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !line.isEmpty else { continue }

            if let finding = parseFinding(from: line) {
                findings.append(finding)
                continue
            }

            if let (key, value) = splitSummaryLine(line) {
                applySummaryValue(value, for: key, to: &summary)
            }
        }

        return (findings, summary)
    }

    static func readErrors(in transcript: String) -> [ScannerReadError] {
        transcript.components(separatedBy: .newlines)
            .compactMap { ScannerReadError.parse($0, home: NSHomeDirectory()) }
    }

    public static func parseYaraTranscript(_ transcript: String) -> [ThreatFinding] {
        transcript
            .components(separatedBy: .newlines)
            .compactMap { parseYaraFinding(from: $0.trimmingCharacters(in: .whitespacesAndNewlines)) }
    }

    private func optionalVersion(for executable: URL?) async -> String? {
        guard let executable else { return nil }
        return try? await versionDescription(for: executable)
    }

    public func versionDescription(for executable: URL) async throws -> String? {
        let result = try await runner.run(executable: executable, arguments: ["--version"])
        return result.transcript
            .components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .first { !$0.isEmpty }
    }

    private func executableOverride(_ override: URL?) -> URL? {
        guard let override else { return nil }
        return fileManager.isExecutableFile(atPath: override.path) ? override : nil
    }

    private func existingDirectory(_ override: URL?) -> URL? {
        guard let override else { return nil }
        var isDirectory: ObjCBool = false
        return fileManager.fileExists(atPath: override.path, isDirectory: &isDirectory) && isDirectory.boolValue ? override : nil
    }

    private func firstExecutable(named executableName: String) -> URL? {
        for directory in executableSearchPaths() {
            let candidate = directory.appendingPathComponent(executableName)
            if fileManager.isExecutableFile(atPath: candidate.path) {
                return candidate
            }
        }

        return nil
    }

    private func firstDirectory(in directories: [URL]) -> URL? {
        directories.first { existingDirectory($0) != nil }
    }

    private func freshclamLayout(for updater: URL) -> FreshclamLayout {
        let clamavConfigDirectory = clamavConfigDirectory(for: updater)
        let certsDirectory = clamavConfigDirectory.appendingPathComponent("certs", isDirectory: true)

        return FreshclamLayout(
            configuration: clamavConfigDirectory.appendingPathComponent("freshclam.conf"),
            sampleConfiguration: clamavConfigDirectory.appendingPathComponent("freshclam.conf.sample"),
            certsDirectory: existingDirectory(certsDirectory)
        )
    }

    private func clamavConfigDirectory(for executable: URL) -> URL {
        let executableDirectory = executable.deletingLastPathComponent()
        let prefix: URL
        if ["bin", "sbin"].contains(executableDirectory.lastPathComponent) {
            prefix = executableDirectory.deletingLastPathComponent()
        } else {
            prefix = executableDirectory
        }

        return prefix
            .appendingPathComponent("etc", isDirectory: true)
            .appendingPathComponent("clamav", isDirectory: true)
    }

    private func freshclamConfigurationState(for layout: FreshclamLayout?) -> FreshclamConfigurationState {
        guard let layout else { return .unavailable }

        if fileManager.fileExists(atPath: layout.configuration.path) {
            guard let contents = try? String(contentsOf: layout.configuration, encoding: .utf8) else {
                return .missing
            }
            return hasActiveExampleDirective(in: contents) ? .exampleTemplate : .ready
        }

        if fileManager.fileExists(atPath: layout.sampleConfiguration.path) {
            return .sampleOnly
        }

        return .missing
    }

    private func hasActiveExampleDirective(in contents: String) -> Bool {
        contents
            .components(separatedBy: .newlines)
            .contains { line in
                let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
                return trimmed == "Example"
            }
    }

    private func writeGeneratedFreshclamConfiguration(in directory: URL) throws -> URL {
        try fileManager.createDirectory(at: directory, withIntermediateDirectories: true)
        let configuration = """
        # Generated by ClamAV Studio.
        DatabaseMirror database.clamav.net
        ScriptedUpdates yes

        """
        let url = directory.appendingPathComponent("freshclam.conf")
        try configuration.write(to: url, atomically: true, encoding: .utf8)
        return url
    }

    private func signatureDatabaseMetadata(in directory: URL) -> [(name: String, modifiedAt: Date?)] {
        guard let contents = try? fileManager.contentsOfDirectory(
            at: directory,
            includingPropertiesForKeys: [.isRegularFileKey, .contentModificationDateKey],
            options: [.skipsHiddenFiles]
        ) else {
            return []
        }

        return contents
            .filter { url in
                let values = try? url.resourceValues(forKeys: [.isRegularFileKey])
                guard values?.isRegularFile == true else { return false }
                return Self.signatureDatabaseExtensions.contains(url.pathExtension.lowercased())
            }
            .map { url in
                let values = try? url.resourceValues(forKeys: [.contentModificationDateKey])
                return (url.lastPathComponent, values?.contentModificationDate)
            }
            .sorted { $0.0.localizedStandardCompare($1.0) == .orderedAscending }
    }

    private func packageManagerOwns(
        _ executable: URL,
        manager: PackageManagerInstallation
    ) -> Bool {
        switch manager.kind {
        case .homebrew:
            let prefix = manager.executable
                .deletingLastPathComponent()
                .deletingLastPathComponent()
                .standardizedFileURL.path
            return executable.standardizedFileURL.path.hasPrefix(prefix + "/")
        case .macPorts:
            return executable.standardizedFileURL.path.hasPrefix("/opt/local/")
        }
    }

    private func executableSearchPaths() -> [URL] {
        let pathEntries = (ProcessInfo.processInfo.environment["PATH"] ?? "")
            .split(separator: ":")
            .map(String.init)
            .map(URL.init(fileURLWithPath:))

        return (Self.defaultExecutableSearchPaths + pathEntries).uniqued()
    }

    private static let defaultExecutableSearchPaths = [
        URL(fileURLWithPath: "/opt/homebrew/bin"),
        URL(fileURLWithPath: "/opt/homebrew/sbin"),
        URL(fileURLWithPath: "/opt/local/bin"),
        URL(fileURLWithPath: "/opt/local/sbin"),
        URL(fileURLWithPath: "/usr/local/bin"),
        URL(fileURLWithPath: "/usr/local/sbin"),
        URL(fileURLWithPath: "/usr/bin"),
        URL(fileURLWithPath: "/bin")
    ]

    private static let databaseSearchPaths = [
        URL(fileURLWithPath: "/opt/homebrew/var/lib/clamav"),
        URL(fileURLWithPath: "/opt/local/share/clamav"),
        URL(fileURLWithPath: "/opt/local/var/lib/clamav"),
        URL(fileURLWithPath: "/usr/local/var/lib/clamav"),
        URL(fileURLWithPath: "/var/lib/clamav")
    ]

    private static let signatureDatabaseExtensions: Set<String> = [
        "cbc",
        "cld",
        "crb",
        "cud",
        "cvd",
        "fp",
        "ftm",
        "hdb",
        "ign",
        "ign2",
        "ldb",
        "mdb",
        "ndb",
        "sfp",
        "wdb"
    ]

    private static let yaraRuleExtensions: Set<String> = ["yar", "yara"]
}

private struct FreshclamLayout {
    var configuration: URL
    var sampleConfiguration: URL
    var certsDirectory: URL?
}

public extension ClamAVService {
    static func parseFinding(from line: String) -> ThreatFinding? {
        guard line.hasSuffix(" FOUND") else { return nil }
        let withoutSuffix = String(line.dropLast(" FOUND".count))

        guard let separator = withoutSuffix.range(of: ": ", options: .backwards) else {
            return nil
        }

        let filePath = String(withoutSuffix[..<separator.lowerBound])
        let signature = String(withoutSuffix[separator.upperBound...])

        // ClamAV Studio always passes absolute paths, so a detection for a
        // relative path is text injected by a crafted file name, not a result.
        guard filePath.hasPrefix("/"), !signature.isEmpty, !signature.contains("/") else { return nil }

        return ThreatFinding(filePath: filePath, signature: signature, rawLine: line)
    }

    static func parseScannedFile(from line: String) -> String? {
        for suffix in [": OK", ": Empty file", ": Symbolic link"] {
            guard line.hasSuffix(suffix) else { continue }
            let path = String(line.dropLast(suffix.count))
            return path.isEmpty ? nil : path
        }

        return nil
    }

    static func parseYaraFinding(from line: String) -> ThreatFinding? {
        guard !line.isEmpty else { return nil }
        let normalized = line.lowercased()
        let diagnosticPrefixes = [
            "warning:",
            "error:",
            "yara:",
            "could not ",
            "cannot ",
            "invalid "
        ]
        guard !diagnosticPrefixes.contains(where: normalized.hasPrefix) else { return nil }

        let tokens = line.split(separator: " ", maxSplits: 1, omittingEmptySubsequences: true)
        guard tokens.count == 2 else { return nil }

        let signature = String(tokens[0])
        let remainder = String(tokens[1])
        let path = remainder.hasPrefix("[") ? pathAfterYaraMetadata(remainder) : remainder

        // ClamAV Studio always invokes YARA with an absolute target. Requiring
        // an absolute result path keeps arbitrary diagnostic prose from being
        // interpreted as a rule match.
        guard !signature.isEmpty, path.hasPrefix("/") else { return nil }
        return ThreatFinding(filePath: path, signature: "YARA: \(signature)", rawLine: line)
    }

    private static func pathAfterYaraMetadata(_ text: String) -> String {
        guard let closing = text.firstIndex(of: "]") else { return text }
        return text[text.index(after: closing)...]
            .trimmingCharacters(in: .whitespacesAndNewlines)
    }
}

extension ClamAVService {
    static func splitSummaryLine(_ line: String) -> (String, String)? {
        guard let separator = line.range(of: ":") else { return nil }
        let key = String(line[..<separator.lowerBound]).trimmingCharacters(in: .whitespacesAndNewlines)
        let value = String(line[separator.upperBound...]).trimmingCharacters(in: .whitespacesAndNewlines)
        guard !key.isEmpty, !value.isEmpty else { return nil }
        return (key, value)
    }

    static func applySummaryValue(_ value: String, for key: String, to summary: inout ScanSummary) {
        switch key {
        case "Known viruses":
            summary.knownViruses = value.integerPrefix
        case "Scanned directories":
            summary.scannedDirectories = value.integerPrefix
        case "Scanned files":
            summary.scannedFiles = value.integerPrefix
        case "Infected files":
            summary.infectedFiles = value.integerPrefix
        case "Total errors":
            summary.totalErrors = value.integerPrefix
        case "Data scanned":
            summary.dataScanned = value
        case "Data read":
            summary.dataRead = value
        case "Time":
            summary.elapsedSeconds = value.doublePrefix
        default:
            break
        }
    }
}

private final class LockedYaraProgressState: @unchecked Sendable {
    private let lock = NSLock()
    private let progressHandler: @Sendable (ScanProgressEvent) -> Void
    private var storedFindings: [ThreatFinding] = []

    init(progressHandler: @escaping @Sendable (ScanProgressEvent) -> Void) {
        self.progressHandler = progressHandler
    }

    var findings: [ThreatFinding] {
        lock.lock()
        defer { lock.unlock() }
        return storedFindings
    }

    func consume(_ line: String) {
        let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }

        progressHandler(.output(trimmed))

        if let finding = ClamAVService.parseYaraFinding(from: trimmed) {
            lock.lock()
            if !storedFindings.contains(where: { $0.rawLine == finding.rawLine }) {
                storedFindings.append(finding)
            }
            lock.unlock()
            progressHandler(.finding(finding))
        }
    }
}

private extension Array where Element: Hashable {
    func uniqued() -> [Element] {
        var seen = Set<Element>()
        return filter { seen.insert($0).inserted }
    }
}

extension Array {
    func uniqued<Key: Hashable>(by keyPath: KeyPath<Element, Key>) -> [Element] {
        var seen = Set<Key>()
        return filter { seen.insert($0[keyPath: keyPath]).inserted }
    }
}

extension ScanSummary {
    func merging(_ other: ScanSummary) -> ScanSummary {
        ScanSummary(
            knownViruses: other.knownViruses ?? knownViruses,
            scannedDirectories: other.scannedDirectories ?? scannedDirectories,
            scannedFiles: other.scannedFiles ?? scannedFiles,
            infectedFiles: other.infectedFiles ?? infectedFiles,
            totalErrors: other.totalErrors ?? totalErrors,
            dataScanned: other.dataScanned ?? dataScanned,
            dataRead: other.dataRead ?? dataRead,
            elapsedSeconds: other.elapsedSeconds ?? elapsedSeconds
        )
    }
}

private extension String {
    var integerPrefix: Int? {
        let characters = prefix { $0.isNumber }
        return Int(characters)
    }

    var doublePrefix: Double? {
        let characters = prefix { $0.isNumber || $0 == "." }
        return Double(characters)
    }
}
