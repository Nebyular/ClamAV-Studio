import Darwin
import Foundation

/// A path or name pattern that is skipped while scanning.
///
/// - A pattern containing `/` matches a full path (a leading `~` means the
///   home folder). Without wildcards it matches that path and everything in it.
/// - A pattern without `/` matches a file or folder name anywhere, e.g. `*.photoslibrary`.
public struct ExclusionRule: Codable, Hashable, Identifiable, Sendable {
    public var pattern: String
    public var reason: String?

    public var id: String { pattern }

    public init(_ pattern: String, reason: String? = nil) {
        self.pattern = pattern
        self.reason = reason
    }

    public func expandedPattern(home: String) -> String {
        if pattern == "~" { return home }
        if pattern.hasPrefix("~/") { return home + pattern.dropFirst() }
        return pattern
    }

    public func matches(path: String, name: String, home: String) -> Bool {
        let expanded = expandedPattern(home: home)
        if expanded.contains("/") {
            if expanded.contains("*") || expanded.contains("?") || expanded.contains("[") {
                return fnmatch(expanded, path, 0) == 0
            }
            let trimmed = expanded.hasSuffix("/") ? String(expanded.dropLast()) : expanded
            return path == trimmed || path.hasPrefix(trimmed + "/")
        }
        return fnmatch(expanded, name, 0) == 0
    }
}

/// One place to scan and how much of it.
public struct ScanTargetSpec: Codable, Hashable, Sendable {
    public var url: URL
    /// When true, only files that can run or install code are scanned:
    /// executables, scripts, installers, archives, bundles and downloads.
    public var riskyFilesOnly: Bool

    public init(_ url: URL, riskyFilesOnly: Bool = false) {
        self.url = url.standardizedFileURL
        self.riskyFilesOnly = riskyFilesOnly
    }
}

public enum ScanPreset: String, Codable, CaseIterable, Identifiable, Sendable {
    case quick
    case full
    case custom

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .quick: return "Quick Scan"
        case .full: return "Full Scan"
        case .custom: return "Custom Scan"
        }
    }

    public var summary: String {
        switch self {
        case .quick:
            return "Checks the places malware usually lands: Downloads, Desktop, Mail attachments, startup items, apps and temporary files."
        case .full:
            return "Checks your home folder, apps and shared system folders. Skips macOS system files, other drives and files that are only stored in the cloud."
        case .custom:
            return "Checks the files and folders you choose."
        }
    }
}

/// Everything the enumerator needs to know about what to scan.
public struct ScanScope: Codable, Equatable, Sendable {
    public var targets: [ScanTargetSpec]
    public var recursive: Bool
    public var exclusions: [ExclusionRule]
    /// Do not follow folders onto other volumes (external drives, network
    /// shares, Time Machine).
    public var stayOnTargetVolume: Bool
    /// Do not open iCloud Drive, Dropbox, OneDrive or other File Provider
    /// placeholders, which would make macOS download them.
    public var skipCloudOnlyFiles: Bool

    public init(
        targets: [ScanTargetSpec],
        recursive: Bool = true,
        exclusions: [ExclusionRule] = [],
        stayOnTargetVolume: Bool = true,
        skipCloudOnlyFiles: Bool = true
    ) {
        self.targets = targets
        self.recursive = recursive
        self.exclusions = exclusions
        self.stayOnTargetVolume = stayOnTargetVolume
        self.skipCloudOnlyFiles = skipCloudOnlyFiles
    }

    public var primaryTarget: URL {
        targets.first?.url ?? URL(fileURLWithPath: NSHomeDirectory())
    }

    /// Exclusions that protect performance and privacy on every Mac.
    public static func defaultExclusions(appSupportDirectory: URL?, databaseDirectory: URL?) -> [ExclusionRule] {
        var rules: [ExclusionRule] = [
            ExclusionRule("/System", reason: "Signed, read-only macOS system volume"),
            ExclusionRule("/usr/bin", reason: "macOS system volume"),
            ExclusionRule("/usr/sbin", reason: "macOS system volume"),
            ExclusionRule("/usr/lib", reason: "macOS system volume"),
            ExclusionRule("/usr/libexec", reason: "macOS system volume"),
            ExclusionRule("/usr/share", reason: "macOS system volume"),
            ExclusionRule("/bin", reason: "macOS system volume"),
            ExclusionRule("/sbin", reason: "macOS system volume"),
            ExclusionRule("/dev", reason: "Devices, not files"),
            ExclusionRule("/private/var/vm", reason: "Swap and sleep image"),
            ExclusionRule("/Volumes", reason: "Other drives are scanned separately"),
            ExclusionRule("/cores", reason: "Crash memory dumps"),
            ExclusionRule(".Spotlight-V100", reason: "Spotlight index"),
            ExclusionRule(".fseventsd", reason: "File system event log"),
            ExclusionRule(".DocumentRevisions-V100", reason: "Document version store"),
            ExclusionRule(".MobileBackups", reason: "Local Time Machine snapshots"),
            ExclusionRule("Backups.backupdb", reason: "Time Machine backups"),
            ExclusionRule("~/Library/Caches/com.apple.*", reason: "macOS caches")
        ]
        if let appSupportDirectory {
            rules.append(ExclusionRule(appSupportDirectory.path, reason: "ClamAV Studio's own reports and quarantine"))
        }
        if let databaseDirectory {
            rules.append(ExclusionRule(databaseDirectory.path, reason: "ClamAV's own signature database"))
        }
        return rules
    }

    /// Large media libraries rarely contain malware and take a long time.
    public static let mediaLibraryExclusions: [ExclusionRule] = [
        ExclusionRule("*.photoslibrary", reason: "Photos library"),
        ExclusionRule("~/Music/Music", reason: "Music library"),
        ExclusionRule("*.tvlibrary", reason: "TV library")
    ]

    public static func quickScanTargets(home: URL, temporaryDirectory: URL, fileManager: FileManager = .default) -> [ScanTargetSpec] {
        let candidates: [ScanTargetSpec] = [
            ScanTargetSpec(home.appendingPathComponent("Downloads")),
            ScanTargetSpec(home.appendingPathComponent("Desktop")),
            ScanTargetSpec(home.appendingPathComponent("Library/Containers/com.apple.mail/Data/Library/Mail Downloads")),
            ScanTargetSpec(home.appendingPathComponent("Library/Mail Downloads")),
            ScanTargetSpec(home.appendingPathComponent("Library/LaunchAgents")),
            ScanTargetSpec(URL(fileURLWithPath: "/Library/LaunchAgents")),
            ScanTargetSpec(URL(fileURLWithPath: "/Library/LaunchDaemons")),
            ScanTargetSpec(URL(fileURLWithPath: "/Library/StartupItems")),
            ScanTargetSpec(home.appendingPathComponent("Documents"), riskyFilesOnly: true),
            ScanTargetSpec(home.appendingPathComponent("Library/Application Support"), riskyFilesOnly: true),
            ScanTargetSpec(URL(fileURLWithPath: "/Applications"), riskyFilesOnly: true),
            ScanTargetSpec(home.appendingPathComponent("Applications"), riskyFilesOnly: true),
            ScanTargetSpec(URL(fileURLWithPath: "/Users/Shared")),
            ScanTargetSpec(URL(fileURLWithPath: "/private/tmp")),
            ScanTargetSpec(temporaryDirectory)
        ]
        return candidates.filter { fileManager.fileExists(atPath: $0.url.path) }
    }

    public static func fullScanTargets(home: URL, fileManager: FileManager = .default) -> [ScanTargetSpec] {
        let candidates = [
            home,
            URL(fileURLWithPath: "/Applications"),
            URL(fileURLWithPath: "/Library"),
            URL(fileURLWithPath: "/Users/Shared"),
            URL(fileURLWithPath: "/usr/local"),
            URL(fileURLWithPath: "/opt"),
            URL(fileURLWithPath: "/private/tmp"),
            URL(fileURLWithPath: "/private/var/folders")
        ]
        return candidates
            .filter { fileManager.fileExists(atPath: $0.path) }
            .map { ScanTargetSpec($0) }
    }

    /// Drops targets that are inside another target, so nothing is scanned twice.
    public var normalizedTargets: [ScanTargetSpec] {
        let sorted = targets.sorted { $0.url.path.count < $1.url.path.count }
        var kept: [ScanTargetSpec] = []
        for target in sorted {
            let path = target.url.path
            let coveredBy = kept.first { existing in
                let base = existing.url.path == "/" ? "" : existing.url.path
                return (path == existing.url.path || path.hasPrefix(base + "/"))
                    && (!existing.riskyFilesOnly || target.riskyFilesOnly)
            }
            if coveredBy == nil {
                kept.append(target)
            }
        }
        // Keep the caller's order for display and scanning priority.
        return targets.filter { kept.contains($0) }
    }
}
