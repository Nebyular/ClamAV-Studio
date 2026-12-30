import Darwin
import Foundation

public struct ScanReportLoadResult: Sendable {
    public var reports: [ScanReport]
    public var warnings: [String]

    public init(reports: [ScanReport], warnings: [String] = []) {
        self.reports = reports
        self.warnings = warnings
    }
}

public struct ScanReportStore {
    public let directory: URL
    public var maximumReportCount: Int

    public init(directory: URL, maximumReportCount: Int = 50) {
        self.directory = directory
        self.maximumReportCount = max(maximumReportCount, 1)
    }

    public func load() throws -> ScanReportLoadResult {
        try prepareDirectory()

        return try withLock(exclusive: false) {
            let urls = try FileManager.default.contentsOfDirectory(
                at: directory,
                includingPropertiesForKeys: [.isRegularFileKey],
                options: [.skipsHiddenFiles]
            )
            .filter { $0.pathExtension.lowercased() == "json" }

            let decoder = JSONDecoder()
            decoder.dateDecodingStrategy = .iso8601

            var reports: [ScanReport] = []
            var warnings: [String] = []
            for url in urls {
                do {
                    let data = try Data(contentsOf: url, options: [.mappedIfSafe])
                    reports.append(try decoder.decode(ScanReport.self, from: data))
                } catch {
                    warnings.append("Ignored unreadable report \(url.lastPathComponent): \(error.localizedDescription)")
                }
            }

            reports.sort { $0.endedAt > $1.endedAt }
            return ScanReportLoadResult(
                reports: Array(reports.prefix(maximumReportCount)),
                warnings: warnings
            )
        }
    }

    public func save(_ report: ScanReport) throws {
        try prepareDirectory()

        try withLock(exclusive: true) {
            try writeUnlocked(report.persisted())
            try removeReportsBeyondLimitUnlocked()
        }
    }

    public func remove(id: UUID) throws {
        try prepareDirectory()
        try withLock(exclusive: true) {
            let url = directory.appendingPathComponent("\(id.uuidString.lowercased()).json")
            if FileManager.default.fileExists(atPath: url.path) {
                try FileManager.default.removeItem(at: url)
            }
        }
    }

    @discardableResult
    public func removeAll() throws -> Int {
        try prepareDirectory()

        return try withLock(exclusive: true) {
            let urls = try FileManager.default.contentsOfDirectory(
                at: directory,
                includingPropertiesForKeys: [.isRegularFileKey],
                options: [.skipsHiddenFiles]
            )
            .filter { $0.pathExtension.lowercased() == "json" }

            for url in urls {
                try FileManager.default.removeItem(at: url)
            }
            return urls.count
        }
    }

    public func migrateLegacyHistoryIfNeeded(from legacyURL: URL) throws -> Int {
        guard FileManager.default.fileExists(atPath: legacyURL.path) else { return 0 }
        try prepareDirectory()

        return try withLock(exclusive: true) {
            let data = try Data(contentsOf: legacyURL, options: [.mappedIfSafe])
            let decoder = JSONDecoder()
            decoder.dateDecodingStrategy = .iso8601
            let reports = try decoder.decode([ScanReport].self, from: data)

            for report in reports.prefix(maximumReportCount) {
                try writeUnlocked(report.persisted())
            }

            let legacyDirectory = directory
                .deletingLastPathComponent()
                .appendingPathComponent("Legacy", isDirectory: true)
            try FileManager.default.createDirectory(
                at: legacyDirectory,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700]
            )
            try FileManager.default.setAttributes(
                [.posixPermissions: 0o700],
                ofItemAtPath: legacyDirectory.path
            )

            var archivedURL = legacyDirectory.appendingPathComponent("scan-history-v1.json")
            if FileManager.default.fileExists(atPath: archivedURL.path) {
                archivedURL = legacyDirectory.appendingPathComponent(
                    "scan-history-v1-\(Int(Date().timeIntervalSince1970)).json"
                )
            }
            try FileManager.default.moveItem(at: legacyURL, to: archivedURL)
            try FileManager.default.setAttributes(
                [.posixPermissions: 0o600],
                ofItemAtPath: archivedURL.path
            )
            try removeReportsBeyondLimitUnlocked()
            return min(reports.count, maximumReportCount)
        }
    }

    private func prepareDirectory() throws {
        try FileManager.default.createDirectory(
            at: directory,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        try FileManager.default.setAttributes(
            [.posixPermissions: 0o700],
            ofItemAtPath: directory.path
        )
    }

    private func writeUnlocked(_ report: ScanReport) throws {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        let url = directory.appendingPathComponent("\(report.id.uuidString.lowercased()).json")
        try encoder.encode(report).write(to: url, options: .atomic)
        try FileManager.default.setAttributes(
            [.posixPermissions: 0o600],
            ofItemAtPath: url.path
        )
    }

    private func removeReportsBeyondLimitUnlocked() throws {
        let result = try loadUnlocked()
        for report in result.dropFirst(maximumReportCount) {
            let url = directory.appendingPathComponent("\(report.id.uuidString.lowercased()).json")
            try? FileManager.default.removeItem(at: url)
        }
    }

    private func loadUnlocked() throws -> [ScanReport] {
        let urls = try FileManager.default.contentsOfDirectory(
            at: directory,
            includingPropertiesForKeys: [.isRegularFileKey],
            options: [.skipsHiddenFiles]
        )
        .filter { $0.pathExtension.lowercased() == "json" }

        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return urls.compactMap { url in
            guard let data = try? Data(contentsOf: url, options: [.mappedIfSafe]) else { return nil }
            return try? decoder.decode(ScanReport.self, from: data)
        }
        .sorted { $0.endedAt > $1.endedAt }
    }

    private func withLock<T>(exclusive: Bool, _ body: () throws -> T) throws -> T {
        let lockURL = directory.appendingPathComponent(".history.lock")
        let descriptor = open(lockURL.path, O_CREAT | O_RDWR, S_IRUSR | S_IWUSR)
        guard descriptor >= 0 else {
            throw CocoaError(.fileWriteUnknown)
        }
        defer { close(descriptor) }

        guard flock(descriptor, exclusive ? LOCK_EX : LOCK_SH) == 0 else {
            throw CocoaError(.fileLocking)
        }
        defer { flock(descriptor, LOCK_UN) }

        return try body()
    }
}
