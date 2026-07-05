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

public struct DefinitionReadiness: Equatable, Sendable {
    public var configurationState: FreshclamConfigurationState
    public var configurationPath: URL?
    public var sampleConfigurationPath: URL?
    public var certsDirectory: URL?
    public var databaseState: SignatureDatabaseState
    public var databaseDirectory: URL?
    public var signatureFiles: [String]
    public var issues: [String]

    public init(
        configurationState: FreshclamConfigurationState,
        configurationPath: URL? = nil,
        sampleConfigurationPath: URL? = nil,
        certsDirectory: URL? = nil,
        databaseState: SignatureDatabaseState,
        databaseDirectory: URL? = nil,
        signatureFiles: [String] = [],
        issues: [String] = []
    ) {
        self.configurationState = configurationState
        self.configurationPath = configurationPath
        self.sampleConfigurationPath = sampleConfigurationPath
        self.certsDirectory = certsDirectory
        self.databaseState = databaseState
        self.databaseDirectory = databaseDirectory
        self.signatureFiles = signatureFiles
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

    public var statusMessage: String {
        if canScanWithClamAV {
            return "Definitions ready"
        }

        return issues.first ?? "Definitions need attention"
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

    public init(
        configurationState: DaemonConfigurationState,
        configurationPath: URL? = nil,
        sampleConfigurationPath: URL? = nil,
        canScan: Bool = false,
        statusMessage: String,
        diagnosticOutput: String = ""
    ) {
        self.configurationState = configurationState
        self.configurationPath = configurationPath
        self.sampleConfigurationPath = sampleConfigurationPath
        self.canScan = canScan
        self.statusMessage = statusMessage
        self.diagnosticOutput = diagnosticOutput
    }

    public static let unknown = DaemonReadiness(
        configurationState: .unavailable,
        statusMessage: "ClamAV daemon has not been checked."
    )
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

    public init(
        startedAt: Date,
        endedAt: Date,
        plan: EngineUpdatePlan,
        terminationStatus: Int32,
        transcript: String
    ) {
        self.startedAt = startedAt
        self.endedAt = endedAt
        self.plan = plan
        self.terminationStatus = terminationStatus
        self.transcript = transcript
    }

    public var completedSuccessfully: Bool {
        terminationStatus == 0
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

    public init(
        id: UUID = UUID(),
        filePath: String,
        signature: String,
        rawLine: String
    ) {
        self.id = id
        self.filePath = filePath
        self.signature = signature
        self.rawLine = rawLine
    }
}

public struct YaraScanOptions: Codable, Equatable, Sendable {
    public var rulesPath: URL
    public var recursive: Bool
    public var includeMetadata: Bool

    public init(rulesPath: URL, recursive: Bool = true, includeMetadata: Bool = true) {
        self.rulesPath = rulesPath
        self.recursive = recursive
        self.includeMetadata = includeMetadata
    }

    public func arguments(target: URL) -> [String] {
        var arguments: [String] = []

        if recursive {
            arguments.append("-r")
        }

        if includeMetadata {
            arguments.append("-m")
        }

        arguments.append(rulesPath.path)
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
        transcript: String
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
    }

    public var foundThreats: Bool {
        !findings.isEmpty || (summary.infectedFiles ?? 0) > 0 || terminationStatus == 1
    }

    public var completedSuccessfully: Bool {
        terminationStatus == 0 || terminationStatus == 1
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
