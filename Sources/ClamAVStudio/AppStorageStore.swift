import ClamAVCore
import Foundation

struct AppStorageStore {
    var fileManager: FileManager = .default

    func supportDirectory() throws -> URL {
        guard let base = fileManager.urls(for: .applicationSupportDirectory, in: .userDomainMask).first else {
            throw CocoaError(.fileNoSuchFile)
        }
        return try secureDirectory(base.appendingPathComponent("ClamAV Studio", isDirectory: true))
    }

    func quarantineDirectory() throws -> URL {
        var directory = try secureDirectory(
            supportDirectory().appendingPathComponent("Quarantine", isDirectory: true)
        )
        // Keep quarantined malware out of Time Machine and Spotlight.
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? directory.setResourceValues(values)
        let marker = directory.appendingPathComponent(".metadata_never_index")
        if !fileManager.fileExists(atPath: marker.path) {
            fileManager.createFile(atPath: marker.path, contents: nil, attributes: [.posixPermissions: 0o600])
        }
        return directory
    }

    func engineDirectory() throws -> URL {
        try secureDirectory(
            supportDirectory().appendingPathComponent("Engine", isDirectory: true)
        )
    }

    func allowedFilesURL() throws -> URL {
        try supportDirectory().appendingPathComponent("always-ignored.json")
    }

    func fullScanResumeURL() throws -> URL {
        try supportDirectory().appendingPathComponent("full-scan.resume")
    }

    func deleteReport(id: UUID) throws {
        try ScanReportStore(directory: reportsDirectory()).remove(id: id)
    }

    func freshclamDirectory() throws -> URL {
        try secureDirectory(
            supportDirectory().appendingPathComponent("Freshclam", isDirectory: true)
        )
    }

    func reportsDirectory() throws -> URL {
        try secureDirectory(
            supportDirectory().appendingPathComponent("Reports", isDirectory: true)
        )
    }

    func loadReports() throws -> ScanReportLoadResult {
        let support = try supportDirectory()
        let reportStore = ScanReportStore(directory: try reportsDirectory())
        let legacy = support.appendingPathComponent("scan-history.json")
        var migrationWarning: String?

        if fileManager.fileExists(atPath: legacy.path) {
            do {
                let count = try reportStore.migrateLegacyHistoryIfNeeded(from: legacy)
                migrationWarning = "Moved \(counted(count, "older scan report")) into the new History."
            } catch {
                migrationWarning = "Couldn't bring over older scan history: \(error.localizedDescription)"
            }
        }

        var result = try reportStore.load()
        if let migrationWarning {
            result.warnings.insert(migrationWarning, at: 0)
        }
        return result
    }

    func saveReport(_ report: ScanReport) throws {
        try ScanReportStore(directory: reportsDirectory()).save(report)
    }

    @discardableResult
    func clearReports() throws -> Int {
        let support = try supportDirectory()
        let removedReportCount = try ScanReportStore(directory: try reportsDirectory()).removeAll()

        // A failed migration could leave the old aggregate history file behind.
        // Remove it too so clearing history cannot repopulate itself on reload.
        let legacyHistoryURL = support.appendingPathComponent("scan-history.json")
        if fileManager.fileExists(atPath: legacyHistoryURL.path) {
            try fileManager.removeItem(at: legacyHistoryURL)
        }

        return removedReportCount
    }

    func loadQuarantineItems() throws -> [QuarantineItem] {
        let items = try load([QuarantineItem].self, from: quarantineManifestURL()) ?? []
        _ = try quarantineDirectory()
        for item in items where fileManager.fileExists(atPath: item.quarantinedPath) {
            try? fileManager.setAttributes(
                [.posixPermissions: 0o600],
                ofItemAtPath: item.quarantinedPath
            )
        }
        return items
    }

    func saveQuarantineItems(_ items: [QuarantineItem]) throws {
        try save(items, to: quarantineManifestURL())
    }

    func loadSchedules() throws -> [ScanSchedule] {
        let url = try schedulesURL()
        do {
            return try load([ScanSchedule].self, from: url) ?? []
        } catch {
            // Never let a later save overwrite schedules this version could not
            // read: keep the original beside it for recovery.
            let backup = url.deletingPathExtension()
                .appendingPathExtension("unreadable-\(Int(Date().timeIntervalSince1970)).json")
            try? fileManager.copyItem(at: url, to: backup)
            throw error
        }
    }

    func saveSchedules(_ schedules: [ScanSchedule]) throws {
        try save(schedules, to: schedulesURL())
    }

    private func quarantineManifestURL() throws -> URL {
        try supportDirectory().appendingPathComponent("quarantine.json")
    }

    private func schedulesURL() throws -> URL {
        try supportDirectory().appendingPathComponent("schedules.json")
    }

    private func secureDirectory(_ url: URL) throws -> URL {
        try fileManager.createDirectory(
            at: url,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        try fileManager.setAttributes(
            [.posixPermissions: 0o700],
            ofItemAtPath: url.path
        )
        return url
    }

    private func load<Value: Decodable>(_ type: Value.Type, from url: URL) throws -> Value? {
        guard fileManager.fileExists(atPath: url.path) else { return nil }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return try decoder.decode(type, from: Data(contentsOf: url, options: [.mappedIfSafe]))
    }

    private func save<Value: Encodable>(_ value: Value, to url: URL) throws {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        try encoder.encode(value).write(to: url, options: .atomic)
        try fileManager.setAttributes(
            [.posixPermissions: 0o600],
            ofItemAtPath: url.path
        )
    }
}
