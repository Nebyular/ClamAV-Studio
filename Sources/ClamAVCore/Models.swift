import Foundation

public struct ClamAVInstallation: Equatable, Sendable {
    public var scanner: URL?
    public var daemonScanner: URL?
    public var daemon: URL?
    public var updater: URL?
    public var yara: URL?
    public var signatureDatabase: URL?
    public var versionDescription: String?
    public var daemonVersionDescription: String?
    public var yaraVersionDescription: String?

    public init(
        scanner: URL?,
        daemonScanner: URL?,
        daemon: URL?,
        updater: URL?,
        yara: URL?,
        signatureDatabase: URL?,
        versionDescription: String?,
        daemonVersionDescription: String?,
        yaraVersionDescription: String?
    ) {
        self.scanner = scanner
        self.daemonScanner = daemonScanner
        self.daemon = daemon
        self.updater = updater
        self.yara = yara
        self.signatureDatabase = signatureDatabase
        self.versionDescription = versionDescription
        self.daemonVersionDescription = daemonVersionDescription
        self.yaraVersionDescription = yaraVersionDescription
    }

    public static let unknown = ClamAVInstallation(
        scanner: nil,
        daemonScanner: nil,
        daemon: nil,
        updater: nil,
        yara: nil,
        signatureDatabase: nil,
        versionDescription: nil,
        daemonVersionDescription: nil,
        yaraVersionDescription: nil
    )

    public var canScan: Bool {
        scanner != nil || daemonScanner != nil
    }

    public var canUpdateDefinitions: Bool {
        updater != nil
    }

    public func executable(for backend: ScanBackend) -> URL? {
        switch backend {
        case .clamscan:
            return scanner
        case .clamdscan:
            return daemonScanner
        case .yara:
            return yara
        }
    }
}

public enum FreshclamConfigurationState: String, Codable, Equatable, Sendable {
    case unavailable
    case missing
    case sampleOnly
    case exampleTemplate
    case ready

    public var displayName: String {
        switch self {
        case .unavailable:
            return "Not detected"
        case .missing:
            return "Missing"
        case .sampleOnly:
            return "Sample only"
        case .exampleTemplate:
            return "Needs initialization"
        case .ready:
            return "Ready"
        }
    }

    public var needsGeneratedConfiguration: Bool {
        switch self {
        case .missing, .sampleOnly, .exampleTemplate:
            return true
        case .unavailable, .ready:
            return false
        }
    }
}

public enum SignatureDatabaseState: String, Codable, Equatable, Sendable {
    case unavailable
    case empty
    case ready

    public var displayName: String {
        switch self {
        case .unavailable:
            return "Not detected"
        case .empty:
            return "Empty"
        case .ready:
            return "Ready"
        }
    }
}

public enum DefinitionFreshness: String, Equatable, Sendable {
    case unavailable
    case unknown
    case current
    case aging
    case stale

    public var displayName: String {
        switch self {
        case .unavailable:
            return "Unavailable"
        case .unknown:
            return "Update date unknown"
        case .current:
            return "Current"
        case .aging:
            return "Getting old"
        case .stale:
            return "Out of date"
        }
    }
}

public struct DefinitionReadiness: Equatable, Sendable {
    public var configurationState: FreshclamConfigurationState
    public var configurationPath: URL?
    public var sampleConfigurationPath: URL?
    public var certsDirectory: URL?
    public var databaseState: SignatureDatabaseState
    public var databaseDirectory: URL?
    public var signatureFiles: [String]
    public var latestUpdateAt: Date?
    public var issues: [String]

    public init(
        configurationState: FreshclamConfigurationState,
        configurationPath: URL? = nil,
        sampleConfigurationPath: URL? = nil,
        certsDirectory: URL? = nil,
        databaseState: SignatureDatabaseState,
        databaseDirectory: URL? = nil,
        signatureFiles: [String] = [],
        latestUpdateAt: Date? = nil,
        issues: [String] = []
    ) {
        self.configurationState = configurationState
        self.configurationPath = configurationPath
        self.sampleConfigurationPath = sampleConfigurationPath
        self.certsDirectory = certsDirectory
        self.databaseState = databaseState
        self.databaseDirectory = databaseDirectory
        self.signatureFiles = signatureFiles
        self.latestUpdateAt = latestUpdateAt
        self.issues = issues
    }

    public static let unknown = DefinitionReadiness(
        configurationState: .unavailable,
        databaseState: .unavailable
    )

    public var canScanWithClamAV: Bool {
        databaseState == .ready
    }

    public var canUpdateDefinitions: Bool {
        configurationState != .unavailable && databaseDirectory != nil
    }

    public func freshness(at date: Date = Date()) -> DefinitionFreshness {
        guard databaseState == .ready else { return .unavailable }
        guard let latestUpdateAt else { return .unknown }

        let age = max(date.timeIntervalSince(latestUpdateAt), 0)
        if age < 3 * 24 * 60 * 60 {
            return .current
        }
        if age < 7 * 24 * 60 * 60 {
            return .aging
        }
        return .stale
    }

    public var statusMessage: String {
        guard canScanWithClamAV else {
            return issues.first ?? "Definitions need attention"
        }

        switch freshness() {
        case .stale:
            return "Definitions are out of date"
        case .aging:
            return "Definitions should be updated soon"
        case .current, .unknown:
            return "Definitions ready"
        case .unavailable:
            return issues.first ?? "Definitions need attention"
        }
    }
}

public enum DaemonConfigurationState: String, Codable, Equatable, Sendable {
    case unavailable
    case missing
    case sampleOnly
    case exampleTemplate
    case ready

    public var displayName: String {
        switch self {
        case .unavailable:
            return "Not detected"
        case .missing:
            return "Missing"
        case .sampleOnly:
            return "Sample only"
        case .exampleTemplate:
            return "Needs initialization"
        case .ready:
            return "Ready"
        }
    }
}

public struct DaemonReadiness: Equatable, Sendable {
    public var configurationState: DaemonConfigurationState
    public var configurationPath: URL?
    public var sampleConfigurationPath: URL?
    public var canScan: Bool
    public var statusMessage: String
    public var diagnosticOutput: String
    public var scanLimits: DaemonScanLimits?

    public init(
        configurationState: DaemonConfigurationState,
        configurationPath: URL? = nil,
        sampleConfigurationPath: URL? = nil,
        canScan: Bool = false,
        statusMessage: String,
        diagnosticOutput: String = "",
        scanLimits: DaemonScanLimits? = nil
    ) {
        self.configurationState = configurationState
        self.configurationPath = configurationPath
        self.sampleConfigurationPath = sampleConfigurationPath
        self.canScan = canScan
        self.statusMessage = statusMessage
        self.diagnosticOutput = diagnosticOutput
        self.scanLimits = scanLimits
    }

    public static let unknown = DaemonReadiness(
        configurationState: .unavailable,
        statusMessage: "ClamAV daemon has not been checked."
    )
}

public struct DaemonScanLimits: Equatable, Sendable {
    public var maxFileSize: String?
    public var maxScanSize: String?
    public var maxRecursion: String?
    public var alertsWhenLimitsAreExceeded: Bool?

    public init(
        maxFileSize: String? = nil,
        maxScanSize: String? = nil,
        maxRecursion: String? = nil,
        alertsWhenLimitsAreExceeded: Bool? = nil
    ) {
        self.maxFileSize = maxFileSize
        self.maxScanSize = maxScanSize
        self.maxRecursion = maxRecursion
        self.alertsWhenLimitsAreExceeded = alertsWhenLimitsAreExceeded
    }

    public var summary: String {
        var parts: [String] = []
        if let maxFileSize {
            parts.append("file \(maxFileSize)")
        }
        if let maxScanSize {
            parts.append("scan \(maxScanSize)")
        }
        if let maxRecursion {
            parts.append("depth \(maxRecursion)")
        }
        if let alertsWhenLimitsAreExceeded {
            parts.append(alertsWhenLimitsAreExceeded ? "limit alerts on" : "limit alerts off")
        }
        return parts.isEmpty ? "Uses clamd defaults" : parts.joined(separator: ", ")
    }
}

public struct DaemonConfigurationReport: Equatable, Sendable {
    public var configurationPath: URL
    public var backupPath: URL?
    public var databaseDirectory: URL
    public var socketPath: URL
    public var wroteConfiguration: Bool
    public var transcript: String

    public init(
        configurationPath: URL,
        backupPath: URL? = nil,
        databaseDirectory: URL,
        socketPath: URL,
        wroteConfiguration: Bool,
        transcript: String
    ) {
        self.configurationPath = configurationPath
        self.backupPath = backupPath
        self.databaseDirectory = databaseDirectory
        self.socketPath = socketPath
        self.wroteConfiguration = wroteConfiguration
        self.transcript = transcript
    }
}

public enum ScanBackend: String, CaseIterable, Codable, Identifiable, Sendable {
    case clamscan
    case clamdscan
    case yara

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .clamscan:
            return "ClamAV"
        case .clamdscan:
            return "ClamAV Daemon"
        case .yara:
            return "YARA"
        }
    }

    public var commandName: String {
        switch self {
        case .clamscan:
            return "clamscan"
        case .clamdscan:
            return "clamdscan"
        case .yara:
            return "yara"
        }
    }

    public var description: String {
        switch self {
        case .clamscan:
            return "Runs a normal ClamAV scan directly. Best for most users because it does not require a background service."
        case .clamdscan:
            return "Sends work to the ClamAV daemon. It can be faster for repeated scans, but requires clamd to be configured and running."
        case .yara:
            return "Uses custom YARA rule files for specialist malware research. This is an advanced option."
        }
    }

    public var plainLanguageDetail: String {
        switch self {
        case .clamscan:
            return "Best default. It starts when you click scan and does not need a background service."
        case .clamdscan:
            return "For repeat scans or larger folders after daemon setup. It keeps ClamAV running in the background."
        case .yara:
            return "For custom research rules. Keep this off unless you already have YARA rules to use."
        }
    }

    public var shortDescription: String {
        switch self {
        case .clamscan:
            return "Recommended default. Simple, local, no daemon required."
        case .clamdscan:
            return "Faster repeated scans when a configured clamd service is running."
        case .yara:
            return "Advanced custom rule scanning."
        }
    }
}

public enum PackageManagerKind: String, Codable, CaseIterable, Identifiable, Sendable {
    case homebrew
    case macPorts

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .homebrew:
            return "Homebrew"
        case .macPorts:
            return "MacPorts"
        }
    }
}

public struct PackageManagerInstallation: Codable, Equatable, Identifiable, Sendable {
    public var id: PackageManagerKind { kind }
    public var kind: PackageManagerKind
    public var executable: URL
    public var versionDescription: String?

    public init(kind: PackageManagerKind, executable: URL, versionDescription: String? = nil) {
        self.kind = kind
        self.executable = executable
        self.versionDescription = versionDescription
    }
}

public struct EngineUpdatePlan: Codable, Equatable, Identifiable, Sendable {
    public var id: PackageManagerKind { packageManager.kind }
    public var packageManager: PackageManagerInstallation
    public var previewArguments: [String]
    public var updateArguments: [String]
    public var serviceArguments: [String]?

    public init(
        packageManager: PackageManagerInstallation,
        previewArguments: [String],
        updateArguments: [String],
        serviceArguments: [String]? = nil
    ) {
        self.packageManager = packageManager
        self.previewArguments = previewArguments
        self.updateArguments = updateArguments
        self.serviceArguments = serviceArguments
    }

    public var previewCommand: String {
        ([packageManager.executable.path] + previewArguments).joined(separator: " ")
    }

    public var updateCommand: String {
        ([packageManager.executable.path] + updateArguments).joined(separator: " ")
    }
}

public struct EngineUpdateReport: Codable, Equatable, Sendable {
    public var startedAt: Date
    public var endedAt: Date
    public var plan: EngineUpdatePlan
    public var terminationStatus: Int32
    public var transcript: String
    public var serviceTerminationStatus: Int32?
    public var serviceTranscript: String?

    public init(
        startedAt: Date,
        endedAt: Date,
        plan: EngineUpdatePlan,
        terminationStatus: Int32,
        transcript: String,
        serviceTerminationStatus: Int32? = nil,
        serviceTranscript: String? = nil
    ) {
        self.startedAt = startedAt
        self.endedAt = endedAt
        self.plan = plan
        self.terminationStatus = terminationStatus
        self.transcript = transcript
        self.serviceTerminationStatus = serviceTerminationStatus
        self.serviceTranscript = serviceTranscript
    }

    public var completedSuccessfully: Bool {
        terminationStatus == 0 && (serviceTerminationStatus == nil || serviceTerminationStatus == 0)
    }
}

public enum ScanProfile: String, CaseIterable, Codable, Identifiable, Sendable {
    case balanced
    case deep
    case archives
    case multiscan

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .balanced:
            return "Balanced"
        case .deep:
            return "Deep"
        case .archives:
            return "Archives"
        case .multiscan:
            return "Multiscan"
        }
    }

    public func displayName(for backend: ScanBackend) -> String {
        if backend == .clamdscan, self == .balanced {
            return "Standard"
        }
        return displayName
    }

    public static func available(for backend: ScanBackend) -> [ScanProfile] {
        switch backend {
        case .clamscan:
            return [.balanced, .deep, .archives]
        case .clamdscan:
            return [.balanced, .multiscan]
        case .yara:
            return []
        }
    }

    public var plainLanguageSummary: String {
        switch self {
        case .balanced:
            return "Best everyday choice. Checks normal files and common archive contents without being overly slow."
        case .deep:
            return "More thorough. Allows larger files and deeper folders, so it can take noticeably longer."
        case .archives:
            return "For ZIPs and other archives. Uses the largest archive limits and can be slow on backup folders."
        case .multiscan:
            return "Daemon-optimized. Lets clamd split folder work across workers when daemon mode supports it."
        }
    }

    public var userCaution: String {
        switch self {
        case .balanced:
            return "Use this first unless you have a reason to dig deeper."
        case .deep:
            return "Good when you suspect something is hidden or compressed."
        case .archives:
            return "Best for a specific archive-heavy folder, not an entire drive."
        case .multiscan:
            return "Only changes behavior in ClamAV Daemon mode."
        }
    }

    public func plainLanguageSummary(for backend: ScanBackend) -> String {
        if backend == .clamdscan {
            switch self {
            case .balanced:
                return "Uses the daemon's configured limits and scans the selected target normally."
            case .multiscan:
                return "Lets clamd divide a folder across workers for faster repeated scans."
            case .deep, .archives:
                return "This profile is controlled by clamd.conf and cannot be changed for one daemon scan."
            }
        }
        return plainLanguageSummary
    }

    public func userCaution(for backend: ScanBackend) -> String {
        if backend == .clamdscan {
            switch self {
            case .balanced:
                return "Archive size and depth limits come from the daemon configuration."
            case .multiscan:
                return "Best for folders. It does not make the daemon inspect files more deeply."
            case .deep, .archives:
                return "Choose Standard or Multiscan for daemon mode."
            }
        }
        return userCaution
    }

    var additionalArguments: [String] {
        switch self {
        case .balanced:
            return [
                "--max-filesize=100M",
                "--max-scansize=500M",
                "--max-recursion=16"
            ]
        case .deep:
            return [
                "--scan-archive=yes",
                "--max-filesize=400M",
                "--max-scansize=2G",
                "--max-recursion=24"
            ]
        case .archives:
            return [
                "--scan-archive=yes",
                "--max-filesize=1G",
                "--max-scansize=4G",
                "--max-recursion=32"
            ]
        case .multiscan:
            return [
                "--scan-archive=yes",
                "--max-filesize=400M",
                "--max-scansize=2G",
                "--max-recursion=24"
            ]
        }
    }
}

public struct ScanOptions: Codable, Equatable, Sendable {
    public var profile: ScanProfile
    public var recursive: Bool
    public var databasePath: URL?
    public var clamdConfigPath: URL?
    public var streamCleanFiles: Bool

    public init(
        profile: ScanProfile = .balanced,
        recursive: Bool = true,
        databasePath: URL? = nil,
        clamdConfigPath: URL? = nil,
        streamCleanFiles: Bool = false
    ) {
        self.profile = profile
        self.recursive = recursive
        self.databasePath = databasePath
        self.clamdConfigPath = clamdConfigPath
        self.streamCleanFiles = streamCleanFiles
    }

    public func arguments(target: URL, backend: ScanBackend) -> [String] {
        switch backend {
        case .clamscan:
            return clamscanArguments(target: target)
        case .clamdscan:
            return clamdscanArguments(target: target)
        case .yara:
            return []
        }
    }

    public func clamscanArguments(target: URL) -> [String] {
        var arguments = [
            "--stdout",
            "--bell=no",
            "--alert-exceeds-max=yes",
            recursive ? "--recursive=yes" : "--recursive=no"
        ]

        arguments.append(streamCleanFiles ? "--verbose" : "--infected")

        if let databasePath {
            arguments.append("--database=\(databasePath.path)")
        }

        arguments.append(contentsOf: profile.additionalArguments)
        arguments.append(target.path)
        return arguments
    }

    public func clamdscanArguments(target: URL) -> [String] {
        var arguments = [
            "--stdout",
            "--fdpass"
        ]

        if let clamdConfigPath {
            arguments.append("--config-file=\(clamdConfigPath.path)")
        }

        if streamCleanFiles {
            arguments.append("--verbose")
        } else {
            arguments.append("--infected")
        }

        if profile == .multiscan {
            arguments.append("--multiscan")
        }

        arguments.append(target.path)
        return arguments
    }
}

public struct ThreatFinding: Codable, Identifiable, Equatable, Sendable {
    public var id: UUID
    public var filePath: String
    public var signature: String
    public var rawLine: String
    public var kind: FindingKind?
    public var ignoredAt: Date?

    public init(
        id: UUID = UUID(),
        filePath: String,
        signature: String,
        rawLine: String,
        kind: FindingKind? = nil,
        ignoredAt: Date? = nil
    ) {
        self.id = id
        self.filePath = filePath
        self.signature = signature
        self.rawLine = rawLine
        self.kind = kind
        self.ignoredAt = ignoredAt
    }

    public var effectiveKind: FindingKind {
        kind ?? FindingKind.classify(signature: signature)
    }

    // Ignoring acknowledges one saved result. It is intentionally not a
    // scanner exclusion, so a later scan creates a fresh, unreviewed finding.
    public var isIgnored: Bool {
        ignoredAt != nil
    }
}

public enum FindingKind: String, Codable, Equatable, Sendable {
    case malware
    case scanLimit
    case encrypted

    public static func classify(signature: String) -> FindingKind {
        let normalized = signature.lowercased()
        if normalized.contains("heuristics.limits.exceeded") {
            return .scanLimit
        }
        if normalized.contains("heuristics.encrypted") {
            return .encrypted
        }
        return .malware
    }
}

public struct YaraScanOptions: Codable, Equatable, Sendable {
    public var ruleFiles: [URL]
    public var recursive: Bool
    public var includeMetadata: Bool

    public init(ruleFiles: [URL], recursive: Bool = true, includeMetadata: Bool = true) {
        self.ruleFiles = ruleFiles
        self.recursive = recursive
        self.includeMetadata = includeMetadata
    }

    public init(rulesPath: URL, recursive: Bool = true, includeMetadata: Bool = true) {
        self.init(ruleFiles: [rulesPath], recursive: recursive, includeMetadata: includeMetadata)
    }

    public func arguments(target: URL) -> [String] {
        var arguments: [String] = []

        if recursive {
            arguments.append("-r")
        }

        if includeMetadata {
            arguments.append("-m")
        }

        arguments.append(contentsOf: ruleFiles.map(\.path))
        arguments.append(target.path)
        return arguments
    }
}

public struct ScanSummary: Codable, Equatable, Sendable {
    public var knownViruses: Int?
    public var scannedDirectories: Int?
    public var scannedFiles: Int?
    public var infectedFiles: Int?
    public var totalErrors: Int?
    public var dataScanned: String?
    public var dataRead: String?
    public var elapsedSeconds: Double?

    public init(
        knownViruses: Int? = nil,
        scannedDirectories: Int? = nil,
        scannedFiles: Int? = nil,
        infectedFiles: Int? = nil,
        totalErrors: Int? = nil,
        dataScanned: String? = nil,
        dataRead: String? = nil,
        elapsedSeconds: Double? = nil
    ) {
        self.knownViruses = knownViruses
        self.scannedDirectories = scannedDirectories
        self.scannedFiles = scannedFiles
        self.infectedFiles = infectedFiles
        self.totalErrors = totalErrors
        self.dataScanned = dataScanned
        self.dataRead = dataRead
        self.elapsedSeconds = elapsedSeconds
    }
}

public enum ScanOutcome: String, Codable, Equatable, Sendable {
    case noThreatsFound
    case threatsFound
    case incomplete
    case failed

    public var displayName: String {
        switch self {
        case .noThreatsFound:
            return "No threats found"
        case .threatsFound:
            return "Threats found"
        case .incomplete:
            return "Incomplete scan"
        case .failed:
            return "Scan failed"
        }
    }

    public var systemImage: String {
        switch self {
        case .noThreatsFound:
            return "checkmark.shield.fill"
        case .threatsFound:
            return "exclamationmark.shield.fill"
        case .incomplete:
            return "exclamationmark.triangle.fill"
        case .failed:
            return "xmark.octagon.fill"
        }
    }
}

public struct ScanReport: Codable, Identifiable, Equatable, Sendable {
    public var id: UUID
    public var target: URL
    public var profile: ScanProfile
    public var backend: ScanBackend
    public var startedAt: Date
    public var endedAt: Date
    public var terminationStatus: Int32
    public var findings: [ThreatFinding]
    public var summary: ScanSummary
    public var transcript: String
    public var transcriptWasTruncated: Bool?
    public var source: String?
    public var scheduleID: UUID?

    public init(
        id: UUID = UUID(),
        target: URL,
        profile: ScanProfile,
        backend: ScanBackend = .clamscan,
        startedAt: Date,
        endedAt: Date,
        terminationStatus: Int32,
        findings: [ThreatFinding],
        summary: ScanSummary,
        transcript: String,
        transcriptWasTruncated: Bool? = nil,
        source: String? = nil,
        scheduleID: UUID? = nil
    ) {
        self.id = id
        self.target = target
        self.profile = profile
        self.backend = backend
        self.startedAt = startedAt
        self.endedAt = endedAt
        self.terminationStatus = terminationStatus
        self.findings = findings
        self.summary = summary
        self.transcript = transcript
        self.transcriptWasTruncated = transcriptWasTruncated
        self.source = source
        self.scheduleID = scheduleID
    }

    public var foundThreats: Bool {
        if !findings.isEmpty {
            return findings.contains { $0.effectiveKind == .malware }
        }
        return (summary.infectedFiles ?? 0) > 0
            || (backend != .yara && terminationStatus == 1)
    }

    public var completedSuccessfully: Bool {
        switch backend {
        case .clamscan, .clamdscan:
            return terminationStatus == 0 || terminationStatus == 1
        case .yara:
            return terminationStatus == 0
        }
    }

    public var hasCoverageIssues: Bool {
        (summary.totalErrors ?? 0) > 0
            || findings.contains { $0.effectiveKind != .malware }
    }

    public var malwareFindings: [ThreatFinding] {
        findings.filter { $0.effectiveKind == .malware }
    }

    public var ignoredMalwareFindings: [ThreatFinding] {
        malwareFindings.filter(\.isIgnored)
    }

    public var unreviewedMalwareFindings: [ThreatFinding] {
        malwareFindings.filter { !$0.isIgnored }
    }

    public var coverageFindings: [ThreatFinding] {
        findings.filter { $0.effectiveKind != .malware }
    }

    public var outcome: ScanOutcome {
        if foundThreats {
            return .threatsFound
        }
        if !completedSuccessfully {
            return .failed
        }
        if hasCoverageIssues {
            return .incomplete
        }
        return .noThreatsFound
    }

    public func persisted(maxTranscriptCharacters: Int = 65_536) -> ScanReport {
        guard transcript.count > maxTranscriptCharacters else { return self }

        var copy = self
        copy.transcript = String(transcript.suffix(maxTranscriptCharacters))
        copy.transcriptWasTruncated = true
        return copy
    }

    public var diagnosticMessage: String {
        Self.diagnosticMessage(from: transcript)
    }

    static func diagnosticMessage(from transcript: String) -> String {
        let lines = transcript
            .components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }

        return lines.first { line in
            line.localizedCaseInsensitiveContains("error")
        } ?? lines.first ?? "No command output was returned."
    }
}

public struct DefinitionUpdateReport: Codable, Equatable, Sendable {
    public var startedAt: Date
    public var endedAt: Date
    public var terminationStatus: Int32
    public var transcript: String
    public var configurationPath: URL?
    public var usedGeneratedConfiguration: Bool

    public init(
        startedAt: Date,
        endedAt: Date,
        terminationStatus: Int32,
        transcript: String,
        configurationPath: URL? = nil,
        usedGeneratedConfiguration: Bool = false
    ) {
        self.startedAt = startedAt
        self.endedAt = endedAt
        self.terminationStatus = terminationStatus
        self.transcript = transcript
        self.configurationPath = configurationPath
        self.usedGeneratedConfiguration = usedGeneratedConfiguration
    }

    public var completedSuccessfully: Bool {
        terminationStatus == 0
    }

    public var diagnosticMessage: String {
        ScanReport.diagnosticMessage(from: transcript)
    }
}

public enum ScanProgressEvent: Equatable, Sendable {
    case output(String)
    case scannedFile(String)
    case finding(ThreatFinding)
    case summary(ScanSummary)
}

public enum ClamAVError: LocalizedError, Equatable, Sendable {
    case scannerUnavailable
    case updaterUnavailable
    case commandFailed(String)

    public var errorDescription: String? {
        switch self {
        case .scannerUnavailable:
            return "ClamAV scanner was not found."
        case .updaterUnavailable:
            return "ClamAV definition updater was not found."
        case .commandFailed(let message):
            return message
        }
    }
}
