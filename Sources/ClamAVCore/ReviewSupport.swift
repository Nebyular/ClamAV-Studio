import Foundation

/// "1 file", "2,952 files". Used for every count shown to people.
public func counted(_ value: Int, _ singular: String, _ plural: String? = nil) -> String {
    "\(value.formatted()) \(value == 1 ? singular : (plural ?? singular + "s"))"
}

/// Works out which detections still need a decision, across every saved scan.
/// A later clean scan of something else must never hide an earlier threat.
public enum ThreatReview {
    /// - Parameters:
    ///   - reports: newest first.
    ///   - quarantinedPaths: original paths of files now in quarantine.
    ///   - fileExists: whether the detected file is still where it was found.
    /// - Returns: one finding per file, newest first.
    public static func unresolved(
        reports: [ScanReport],
        quarantinedPaths: Set<String>,
        fileExists: (String) -> Bool
    ) -> [ThreatFinding] {
        var decided = Set<String>()
        var result: [ThreatFinding] = []
        for report in reports {
            for finding in report.malwareFindings where decided.insert(finding.filePath).inserted {
                // The newest word on a file wins, so ignoring it once is enough.
                guard !finding.isIgnored,
                      !quarantinedPaths.contains(finding.filePath),
                      fileExists(finding.filePath) else { continue }
                result.append(finding)
            }
            // Always ignoring a file also settles earlier detections in it.
            decided.formUnion(report.allowedFindings.map(\.filePath))
            // A clean scan clears a file only when that exact file was the
            // target. A folder scan may have skipped it.
            if report.outcome == .noThreatsFound {
                // Files the scan couldn't open, or that were too large, weren't cleared.
                let skipped = Set((report.coverage?.unreadable.map(\.path) ?? []) + report.coverageFindings.map(\.filePath))
                decided.formUnion(report.allTargets.map(\.path).filter { !skipped.contains($0) })
            }
        }
        return result
    }

    /// False only when the file is known to be gone. A file that can't be
    /// inspected still counts as present.
    public static func fileMayExist(_ path: String) -> Bool {
        var info = stat()
        guard lstat(path, &info) != 0 else { return true }
        return errno != ENOENT && errno != ENOTDIR
    }
}

/// Tells finished downloads from ones a browser is still writing.
public enum DownloadFiles {
    /// Chrome, Edge and Brave use .crdownload, Firefox .part, Opera .opdownload.
    static let partialExtensions: Set<String> = ["crdownload", "download", "part", "partial", "opdownload", "tmp"]

    public static func isPartial(_ path: String) -> Bool {
        let components = (path as NSString).pathComponents
        guard let name = components.last else { return false }
        if partialExtensions.contains((name as NSString).pathExtension.lowercased()) {
            return true
        }
        // Safari's .download is a folder that holds the unfinished file under its final name.
        return components.dropLast().contains { ($0 as NSString).pathExtension.lowercased() == "download" }
    }

    /// Size and modification time. Two equal stamps mean the file hasn't changed.
    public struct Stamp: Equatable, Sendable {
        public var size: Int64
        public var modifiedAt: TimeInterval
    }

    /// Nil for anything that isn't a regular file.
    public static func stamp(_ path: String) -> Stamp? {
        var info = stat()
        guard lstat(path, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG else { return nil }
        let modified = TimeInterval(info.st_mtimespec.tv_sec) + TimeInterval(info.st_mtimespec.tv_nsec) / 1_000_000_000
        return Stamp(size: Int64(info.st_size), modifiedAt: modified)
    }
}
