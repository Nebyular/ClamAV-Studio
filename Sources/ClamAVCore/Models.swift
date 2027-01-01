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
        case .engine:
            return daemon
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
            return "Sample file only"
        case .exampleTemplate:
            return "Not set up yet"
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
            return "Up to date"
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
            return "Definitions are a few days old"
        case .current:
            return "Definitions are up to date"
        case .unknown:
            return "Definitions are installed"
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
            return "Sample file only"
        case .exampleTemplate:
            return "Not set up yet"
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
        statusMessage: "ClamAV Daemon hasn't been checked yet."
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
    /// ClamAV Studio's own clamd, kept ready by the app and fed over its socket.
    case engine
    case clamscan
    case clamdscan
    case yara

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .engine:
            return "Fast Engine"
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
        case .engine:
            return "clamd"
        case .clamscan:
            return "clamscan"
        case .clamdscan:
            return "clamdscan"
        case .yara:
            return "yara"
        }
    }

    public var plainLanguageDetail: String {
        switch self {
        case .engine:
            return "Best for almost everything. It stays loaded between scans and uses every processor core."
        case .clamscan:
            return "Starts fresh for each scan, so it's slower. It can look deeper into large files and archives. If you choose it, Quick Scan and Full Scan use it too."
        case .clamdscan:
            return "Uses a clamd service you run yourself. Applies to scans from this page."
        case .yara:
            return "Checks files against your own YARA rules instead of malware definitions. Applies to scans from this page."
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
        case .yara, .engine:
            return []
        }
    }

    public var plainLanguageSummary: String {
        switch self {
        case .balanced:
            return "Checks everyday files and common archives."
        case .deep:
            return "Checks more layers of archives. Takes longer."
        case .archives:
            return "Uses the highest limits for ZIPs and other archives."
        case .multiscan:
            return "Splits a folder across several clamd workers."
        }
    }

    public var userCaution: String {
        switch self {
        case .balanced:
            return "Start here."
        case .deep:
            return "Useful if you think something is hidden."
        case .archives:
            return "Use it on one folder, because it's slow on a whole drive."
        case .multiscan:
            return "Only works with ClamAV Daemon."
        }
    }

    public func plainLanguageSummary(for backend: ScanBackend) -> String {
        if backend == .clamdscan {
            switch self {
            case .balanced:
                return "Scans files one at a time."
            case .multiscan:
                return "Scans several files at once, which is faster for folders."
            case .deep, .archives:
                return "Set in clamd.conf."
            }
        }
        return plainLanguageSummary
    }

    public func userCaution(for backend: ScanBackend) -> String {
        if backend == .clamdscan {
            switch self {
            case .balanced:
                return "Size and depth limits come from clamd.conf."
            case .multiscan:
                return "Size and depth limits come from clamd.conf."
            case .deep, .archives:
                return "Choose Standard or Multiscan."
            }
        }
        return userCaution
    }

    /// The profile's own limits, raised to `sizeLimit` if that is higher.
    func limitArguments(sizeLimit: ScanSizeLimit?) -> [String] {
        let (file, scan, recursion): (Int, Int, Int)
        switch self {
        case .balanced: (file, scan, recursion) = (100, 500, 16)
        case .deep, .multiscan: (file, scan, recursion) = (400, 2048, 24)
        case .archives: (file, scan, recursion) = (1024, 4096, 32)
        }
        var arguments = self == .balanced ? [] : ["--scan-archive=yes"]
        let fileLimit = max(file, sizeLimit?.fileMegabytes ?? 0)
        arguments.append("--max-filesize=\(fileLimit)M")
        arguments.append("--max-scansize=\(max(scan, sizeLimit?.scanMegabytes ?? 0))M")
        arguments.append("--max-recursion=\(recursion)")
        // Enough time for the biggest file these limits allow.
        if let needed = ScanSizeLimit.allCases.first(where: { $0.fileMegabytes >= fileLimit }), needed != .standard {
            arguments.append("--max-scantime=\(needed.scanSeconds * 1000)")
        }
        return arguments
    }
}

public struct ScanOptions: Codable, Equatable, Sendable {
    public var profile: ScanProfile
    public var recursive: Bool
    public var databasePath: URL?
    public var clamdConfigPath: URL?
    public var streamCleanFiles: Bool
    /// When set, clamscan reads the files to scan from this newline-separated
    /// list instead of walking the target itself.
    public var fileListPath: URL?
    /// clamscan only. clamd takes its limits from its own configuration.
    public var sizeLimit: ScanSizeLimit?

    public init(
        profile: ScanProfile = .balanced,
        recursive: Bool = true,
        databasePath: URL? = nil,
        clamdConfigPath: URL? = nil,
        streamCleanFiles: Bool = false,
        fileListPath: URL? = nil,
        sizeLimit: ScanSizeLimit? = nil
    ) {
        self.profile = profile
        self.recursive = recursive
        self.databasePath = databasePath
        self.clamdConfigPath = clamdConfigPath
        self.streamCleanFiles = streamCleanFiles
        self.fileListPath = fileListPath
        self.sizeLimit = sizeLimit
    }

    public func arguments(target: URL, backend: ScanBackend) -> [String] {
        switch backend {
        case .clamscan:
            return clamscanArguments(target: target)
        case .clamdscan:
            return clamdscanArguments(target: target)
        case .yara, .engine:
            return []
        }
    }

    public func clamscanArguments(target: URL) -> [String] {
        var arguments = [
            "--stdout",
            "--bell=no",
            "--alert-exceeds-max=yes"
        ]
        if fileListPath == nil {
            arguments.append(recursive ? "--recursive=yes" : "--recursive=no")
        }

        arguments.append(streamCleanFiles ? "--verbose" : "--infected")

        if let databasePath {
            arguments.append("--database=\(databasePath.path)")
        }

        arguments.append(contentsOf: profile.limitArguments(sizeLimit: sizeLimit))
        if let fileListPath {
            arguments.append("--file-list=\(fileListPath.path)")
        } else {
            arguments.append(target.path)
        }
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

extension ThreatFinding {
    /// The file, or what an archive unpacks to, is bigger than the scan's
    /// limit. Other limits, such as nesting depth, are always worth a warning.
    public var isOverSizeLimit: Bool {
        guard effectiveKind == .scanLimit else { return false }
        let name = signature.lowercased()
        return name.contains("maxfilesize") || name.contains("maxscansize")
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
    case cancelled

    public var displayName: String {
        switch self {
        case .noThreatsFound:
            return "No threats found"
        case .threatsFound:
            return "Threats found"
        case .incomplete:
            return "Scan incomplete"
        case .failed:
            return "Scan failed"
        case .cancelled:
            return "Scan stopped"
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
        case .cancelled:
            return "stop.circle.fill"
        }
    }

    /// True only for a finished scan that checked everything and found nothing.
    public var isClean: Bool {
        self == .noThreatsFound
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
    /// All scanned locations. `target` stays the primary one for older readers.
    public var targets: [URL]?
    public var preset: ScanPreset?
    public var coverage: ScanCoverage?
    public var wasCancelled: Bool?
    /// The user's choice to hear about files over the size limit. Off when nil.
    public var warnsAboutLargeFiles: Bool?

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
        scheduleID: UUID? = nil,
        targets: [URL]? = nil,
        preset: ScanPreset? = nil,
        coverage: ScanCoverage? = nil,
        wasCancelled: Bool? = nil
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
        self.targets = targets
        self.preset = preset
        self.coverage = coverage
        self.wasCancelled = wasCancelled
    }

    public var foundThreats: Bool {
        if !findings.isEmpty {
            return findings.contains { $0.effectiveKind == .malware }
        }
        return (summary.infectedFiles ?? 0) > 0
            || ((backend == .clamscan || backend == .clamdscan) && terminationStatus == 1)
    }

    /// Whether the scanner ran to the end. Skipped or unreadable files make a
    /// scan *incomplete*, not *failed*.
    public var completedSuccessfully: Bool {
        switch backend {
        case .clamscan, .clamdscan:
            // clamscan and clamdscan exit with 2 when *any* file had an error,
            // for example one folder macOS would not let them read. If the scan
            // still produced a summary, it ran to the end.
            if terminationStatus == 0 || terminationStatus == 1 {
                return true
            }
            // clamdscan's summary has no file count, only errors.
            return terminationStatus == 2 && (summary.scannedFiles != nil || summary.totalErrors != nil)
        case .engine:
            return terminationStatus != 2
        case .yara:
            return terminationStatus == 0
        }
    }

    public var unreadableCount: Int {
        coverage?.unreadableCount ?? 0
    }

    /// Files that should have been readable but weren't. Files macOS denied,
    /// or that were gone by the time they were reached, don't count.
    public var readProblemCount: Int {
        max(max(summary.totalErrors ?? 0, unreadableCount) - (coverage?.excusedCount ?? 0), 0)
    }

    /// True when access was denied to everything, so there is no result to trust.
    public var wasDeniedEverything: Bool {
        guard let coverage, coverage.deniedCount > 0 else { return false }
        if let scanned = summary.scannedFiles { return scanned == 0 }
        let denied = Set(coverage.unreadable.filter { $0.reason == .permission || $0.reason == .protectedByMacOS }.map(\.path))
        return allTargets.allSatisfy { denied.contains($0.path) }
    }

    public var hasCoverageIssues: Bool {
        readProblemCount > 0
            || wasDeniedEverything
            || largeFilesNeedAttention
            || coverageFindings.contains { !$0.isOverSizeLimit }
    }

    /// Files over the size limit are only listed in the details, unless the
    /// user asked for warnings, picked that very file, or nothing else was
    /// checked. A new download counts as picked.
    public var largeFilesNeedAttention: Bool {
        let large = Set(findings.filter(\.isOverSizeLimit).map(\.filePath))
        guard !large.isEmpty else { return false }
        if warnsAboutLargeFiles == true { return true }
        if let scanned = summary.scannedFiles, scanned <= large.count { return true }
        return allTargets.contains { large.contains($0.path) }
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
        if wasCancelled == true {
            return .cancelled
        }
        if !completedSuccessfully {
            return .failed
        }
        if hasCoverageIssues {
            return .incomplete
        }
        return .noThreatsFound
    }

    /// Every scanned location, newest format first.
    public var allTargets: [URL] {
        if let targets, !targets.isEmpty {
            return targets
        }
        return [target]
    }

    /// A short title for lists, e.g. "Quick Scan" or "Downloads".
    public var displayTitle: String {
        if let preset, preset != .custom {
            return preset.displayName
        }
        let names = allTargets.map(\.lastPathComponent)
        if names.count > 1 {
            return "\(names[0]) and \(names.count - 1) more"
        }
        return names.first ?? target.lastPathComponent
    }

    /// Plain-language result line built from counts, never from raw scanner
    /// output, e.g. "178 files checked · 1 file too large to scan · 2 items couldn't be read".
    public var resultSummaryText: String {
        var parts: [String] = []
        if let scanned = summary.scannedFiles {
            parts.append(Self.count(scanned, "file", "files") + " checked")
        }
        let malware = malwareFindings.count
        if malware > 0 {
            parts.append(Self.count(malware, "threat", "threats"))
        }
        let limits = coverageFindings.filter { $0.effectiveKind == .scanLimit }.count
        if limits > 0 {
            parts.append(Self.count(limits, "file", "files") + " too large to check fully")
        }
        let encrypted = coverageFindings.filter { $0.effectiveKind == .encrypted }.count
        if encrypted > 0 {
            parts.append(Self.count(encrypted, "encrypted file", "encrypted files") + " not checked")
        }
        if readProblemCount > 0 {
            parts.append(Self.count(readProblemCount, "item", "items") + " couldn't be read")
        }
        if let denied = coverage?.deniedCount, denied > 0, parts.count < 4 {
            parts.append(Self.count(denied, "item", "items") + " off limits to scans")
        }
        if let cloud = coverage?.cloudOnlySkipped, cloud > 0 {
            parts.append(Self.count(cloud, "cloud-only file", "cloud-only files") + " not downloaded")
        }
        if wasCancelled == true {
            parts.append("stopped early")
        }
        if parts.isEmpty {
            return outcome == .failed ? failureReason : outcome.displayName
        }
        return parts.joined(separator: " · ")
    }

    /// Why a scan failed, without echoing detection lines as errors.
    public var failureReason: String {
        Self.diagnosticMessage(from: transcript)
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
            // Detection lines and clamscan's companion "Virus(es) detected ERROR"
            // line are results, not reasons for a failure.
            .filter { !$0.hasSuffix(" FOUND") && !$0.localizedCaseInsensitiveContains("Virus(es) detected") }
            .filter { !$0.hasPrefix("LibClamAV Warning: ***") }

        return lines.first { line in
            line.localizedCaseInsensitiveContains("error")
        } ?? lines.first ?? "No command output was returned."
    }

    static func count(_ value: Int, _ singular: String, _ plural: String) -> String {
        "\(value.formatted()) \(value == 1 ? singular : plural)"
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
            return "ClamAV wasn't found."
        case .updaterUnavailable:
            return "Couldn't find freshclam, the tool that updates definitions."
        case .commandFailed(let message):
            return message
        }
    }
}
