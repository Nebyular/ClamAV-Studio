import Foundation

/// A file the user never wants to hear about again, tied to its exact contents.
/// If a single byte changes, scans report it as usual.
public struct AllowedFile: Codable, Equatable, Identifiable, Sendable {
    public var sha256: String
    /// Where the file was when it was added. Only for showing in the list.
    public var path: String
    public var signature: String
    public var addedAt: Date

    public var id: String { sha256 }

    public init(sha256: String, path: String, signature: String, addedAt: Date = Date()) {
        self.sha256 = sha256
        self.path = path
        self.signature = signature
        self.addedAt = addedAt
    }
}

/// The always-ignored files, shared by the app and the background scanner.
public struct AllowedFiles: Sendable {
    private let hashes: Set<String>

    public init(_ files: [AllowedFile] = []) {
        hashes = Set(files.map(\.sha256))
    }

    /// Nothing is ignored if the list can't be read.
    public init(contentsOf url: URL) {
        self.init((try? Self.load(from: url)) ?? [])
    }

    public var isEmpty: Bool { hashes.isEmpty }

    /// Reads the file's current contents, so a changed file never matches.
    public func contains(path: String) -> Bool {
        guard !hashes.isEmpty, let hash = try? FileDigest.sha256(of: URL(fileURLWithPath: path)) else { return false }
        return hashes.contains(hash)
    }

    /// Marks detections in these files, so they no longer count as threats.
    public func apply(to report: ScanReport) -> ScanReport {
        guard !hashes.isEmpty, report.foundThreats else { return report }
        var report = report
        var changed = false
        for index in report.findings.indices
        where report.findings[index].effectiveKind == .malware && contains(path: report.findings[index].filePath) {
            report.findings[index].kind = .allowed
            changed = true
        }
        if changed {
            report.summary.infectedFiles = report.malwareFindings.count
        }
        return report
    }

    public static func load(from url: URL) throws -> [AllowedFile] {
        guard FileManager.default.fileExists(atPath: url.path) else { return [] }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return try decoder.decode([AllowedFile].self, from: Data(contentsOf: url))
    }

    public static func save(_ files: [AllowedFile], to url: URL) throws {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        try encoder.encode(files).write(to: url, options: .atomic)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
    }
}
