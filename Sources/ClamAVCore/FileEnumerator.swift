import Darwin
import Foundation

public struct EnumeratedFile: Equatable, Sendable {
    public var path: String
    public var size: Int64
    /// When macOS last saw the file change, in nanoseconds since 1970.
    public var changedAt: Int64

    public init(path: String, size: Int64, changedAt: Int64 = 0) {
        self.path = path
        self.size = size
        self.changedAt = changedAt
    }
}

/// A file or folder that could not be scanned, and why.
public struct UnreadableItem: Codable, Equatable, Sendable {
    public var path: String
    public var reason: UnreadableReason
    public var message: String?

    public init(path: String, reason: UnreadableReason, message: String? = nil) {
        self.path = path
        self.reason = reason
        self.message = message
    }
}

/// What the enumerator found, skipped and could not read.
public struct ScanCoverage: Codable, Equatable, Sendable {
    public var filesDiscovered: Int
    public var bytesDiscovered: Int64
    public var excludedItems: Int
    public var cloudOnlySkipped: Int
    public var otherVolumesSkipped: Int
    public var lowRiskFilesSkipped: Int
    public var unreadableCount: Int
    /// The first unreadable items, capped so reports stay small.
    public var unreadable: [UnreadableItem]
    /// macOS-private items skipped for lack of Full Disk Access. Not part of
    /// `unreadableCount`.
    public var protectedByMacOSCount: Int?
    /// How many of `unreadableCount` were denied access, or gone before they
    /// could be read. Nil in reports saved before these were counted.
    public var accessDeniedCount: Int?
    public var missingCount: Int?
    /// Files a resumed scan left out, because the stopped one had checked them.
    public var alreadyCheckedCount: Int?

    public init(
        filesDiscovered: Int = 0,
        bytesDiscovered: Int64 = 0,
        excludedItems: Int = 0,
        cloudOnlySkipped: Int = 0,
        otherVolumesSkipped: Int = 0,
        lowRiskFilesSkipped: Int = 0,
        unreadableCount: Int = 0,
        unreadable: [UnreadableItem] = []
    ) {
        self.filesDiscovered = filesDiscovered
        self.bytesDiscovered = bytesDiscovered
        self.excludedItems = excludedItems
        self.cloudOnlySkipped = cloudOnlySkipped
        self.otherVolumesSkipped = otherVolumesSkipped
        self.lowRiskFilesSkipped = lowRiskFilesSkipped
        self.unreadableCount = unreadableCount
        self.unreadable = unreadable
    }

    public static let unreadableSampleLimit = 200

    public mutating func recordUnreadable(_ item: UnreadableItem) {
        if item.reason == .protectedByMacOS {
            protectedByMacOSCount = (protectedByMacOSCount ?? 0) + 1
        } else {
            unreadableCount += 1
            if item.reason == .permission { accessDeniedCount = (accessDeniedCount ?? 0) + 1 }
            if item.reason == .missing { missingCount = (missingCount ?? 0) + 1 }
        }
        if unreadable.count < Self.unreadableSampleLimit {
            unreadable.append(item)
        }
    }

    private func count(_ stored: Int?, _ reason: UnreadableReason) -> Int {
        // Older reports only have the sampled items to go by.
        stored ?? unreadable.filter { $0.reason == reason }.count
    }

    /// Everything macOS refused to let the scan read.
    public var deniedCount: Int {
        count(accessDeniedCount, .permission) + (protectedByMacOSCount ?? 0)
    }

    public var goneCount: Int {
        count(missingCount, .missing)
    }

    /// The part of `unreadableCount` that isn't a problem with the scan.
    public var excusedCount: Int {
        count(accessDeniedCount, .permission) + goneCount
    }
}

/// Walks a `ScanScope` the way macOS expects a well-behaved scanner to.
///
/// - Never opens files; it only reads metadata, so cloud placeholders are not
///   downloaded and privacy prompts are not triggered for skipped items.
/// - Skips symlinks, excluded paths, other volumes and dataless files.
public struct FileEnumerator: Sendable {
    public var home: String

    public init(home: String = NSHomeDirectory()) {
        self.home = home
    }

    /// Calls `emit` for each file to scan. Returns the coverage statistics.
    /// `shouldStop` is polled so a cancelled scan stops walking promptly.
    @discardableResult
    public func enumerate(
        _ scope: ScanScope,
        shouldStop: () -> Bool = { false },
        emit: (EnumeratedFile) -> Void
    ) -> ScanCoverage {
        var coverage = ScanCoverage()
        let fileManager = FileManager.default

        for target in scope.normalizedTargets {
            if shouldStop() { break }
            let rootPath = target.url.path

            var rootInfo = stat()
            guard lstat(rootPath, &rootInfo) == 0 else {
                let code = errno
                if code == ENOENT, Self.isOnDisconnectedDrive(rootPath) {
                    coverage.recordUnreadable(UnreadableItem(path: rootPath, reason: .other, message: "The drive isn't connected."))
                } else {
                    coverage.recordUnreadable(UnreadableItem(path: rootPath, reason: UnreadableReason.classify(errno: code, path: rootPath, home: home)))
                }
                continue
            }

            if isExcluded(path: rootPath, name: target.url.lastPathComponent, scope: scope) {
                coverage.excludedItems += 1
                continue
            }

            let rootIsDirectory = (rootInfo.st_mode & S_IFMT) == S_IFDIR
            if !rootIsDirectory {
                consider(path: rootPath, info: rootInfo, target: target, scope: scope, coverage: &coverage, emit: emit)
                continue
            }

            let rootDevice = rootInfo.st_dev
            var options: FileManager.DirectoryEnumerationOptions = []
            if !scope.recursive {
                options.insert(.skipsSubdirectoryDescendants)
            }

            var enumerationErrors: [UnreadableItem] = []
            guard let enumerator = fileManager.enumerator(
                at: target.url,
                includingPropertiesForKeys: [],
                options: options,
                errorHandler: { url, error in
                    let code = ((error as NSError).userInfo[NSUnderlyingErrorKey] as? NSError)?.code
                        ?? (error as NSError).code
                    let posix: Int32
                    switch (error as NSError).code {
                    case NSFileReadNoPermissionError: posix = EPERM
                    case NSFileNoSuchFileError, NSFileReadNoSuchFileError: posix = ENOENT
                    default: posix = Int32(truncatingIfNeeded: code)
                    }
                    enumerationErrors.append(UnreadableItem(
                        path: url.path,
                        reason: UnreadableReason.classify(errno: posix, path: url.path, home: home)
                    ))
                    return true
                }
            ) else {
                coverage.recordUnreadable(UnreadableItem(path: rootPath, reason: .other))
                continue
            }

            var inspected = 0
            while let item = enumerator.nextObject() as? URL {
                inspected += 1
                if inspected % 512 == 0, shouldStop() { break }

                let path = item.path
                var info = stat()
                guard lstat(path, &info) == 0 else {
                    coverage.recordUnreadable(UnreadableItem(path: path, reason: UnreadableReason.classify(errno: errno, path: path, home: home)))
                    continue
                }

                let type = info.st_mode & S_IFMT
                if type == S_IFDIR {
                    if isExcluded(path: path, name: item.lastPathComponent, scope: scope) {
                        coverage.excludedItems += 1
                        enumerator.skipDescendants()
                    } else if scope.stayOnTargetVolume, info.st_dev != rootDevice {
                        coverage.otherVolumesSkipped += 1
                        enumerator.skipDescendants()
                    }
                    continue
                }

                if isExcluded(path: path, name: item.lastPathComponent, scope: scope) {
                    coverage.excludedItems += 1
                    continue
                }
                consider(path: path, info: info, target: target, scope: scope, coverage: &coverage, emit: emit)
            }

            for item in enumerationErrors {
                coverage.recordUnreadable(item)
            }
        }

        return coverage
    }

    /// An unplugged drive isn't a file that vanished: nothing on it was checked.
    static func isOnDisconnectedDrive(_ path: String) -> Bool {
        let parts = path.split(separator: "/")
        guard parts.count >= 2, parts[0] == "Volumes" else { return false }
        return !FileManager.default.fileExists(atPath: "/Volumes/\(parts[1])")
    }

    private func consider(
        path: String,
        info: stat,
        target: ScanTargetSpec,
        scope: ScanScope,
        coverage: inout ScanCoverage,
        emit: (EnumeratedFile) -> Void
    ) {
        // Only regular files are scanned. Symlinks, sockets, pipes and devices are skipped.
        guard (info.st_mode & S_IFMT) == S_IFREG else { return }

        if scope.skipCloudOnlyFiles, (info.st_flags & UInt32(SF_DATALESS)) != 0 {
            coverage.cloudOnlySkipped += 1
            return
        }

        if target.riskyFilesOnly, !Self.isRisky(path: path, mode: info.st_mode) {
            coverage.lowRiskFilesSkipped += 1
            return
        }

        if path.contains("\n") || path.contains("\r") {
            // Such names cannot be passed safely through text-based scanner output.
            coverage.recordUnreadable(UnreadableItem(path: path, reason: .other, message: "The file name contains a line break."))
            return
        }

        coverage.filesDiscovered += 1
        coverage.bytesDiscovered += Int64(info.st_size)
        emit(EnumeratedFile(
            path: path,
            size: Int64(info.st_size),
            changedAt: Int64(info.st_ctimespec.tv_sec) * 1_000_000_000 + Int64(info.st_ctimespec.tv_nsec)
        ))
    }

    func isExcluded(path: String, name: String, scope: ScanScope) -> Bool {
        scope.exclusions.contains { $0.matches(path: path, name: name, home: home) }
    }

    static let riskyExtensions: Set<String> = [
        "app", "pkg", "mpkg", "dmg", "iso", "zip", "rar", "7z", "gz", "tgz", "bz2", "xz", "tar", "jar",
        "command", "tool", "sh", "bash", "zsh", "csh", "py", "pl", "rb", "js", "jse", "vbs", "ps1",
        "scpt", "scptd", "applescript", "workflow", "action", "terminal", "webloc", "inetloc",
        "dylib", "so", "bundle", "plugin", "kext", "systemextension", "appex", "xpc", "framework",
        "exe", "dll", "msi", "scr", "bat", "cmd", "lnk",
        "doc", "docm", "xls", "xlsm", "ppt", "pptm", "rtf", "pdf", "one", "html", "htm", "svg", "hta",
        "plist"
    ]

    /// Cheap, metadata-only check for files that can run or install code.
    static func isRisky(path: String, mode: mode_t) -> Bool {
        if mode & (S_IXUSR | S_IXGRP | S_IXOTH) != 0 {
            return true
        }
        let ext = (path as NSString).pathExtension.lowercased()
        if riskyExtensions.contains(ext) {
            return true
        }
        return getxattr(path, "com.apple.quarantine", nil, 0, 0, XATTR_NOFOLLOW) >= 0
    }
}
