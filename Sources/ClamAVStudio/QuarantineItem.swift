import Foundation

struct QuarantineItem: Identifiable, Codable, Equatable {
    var id: UUID
    var originalPath: String
    var quarantinedPath: String
    var signature: String
    var quarantinedAt: Date
    var sha256: String?
    var fileSize: Int64?
    var originalPermissions: Int?
    var scanReportID: UUID?

    init(
        id: UUID = UUID(),
        originalPath: String,
        quarantinedPath: String,
        signature: String,
        quarantinedAt: Date = Date(),
        sha256: String? = nil,
        fileSize: Int64? = nil,
        originalPermissions: Int? = nil,
        scanReportID: UUID? = nil
    ) {
        self.id = id
        self.originalPath = originalPath
        self.quarantinedPath = quarantinedPath
        self.signature = signature
        self.quarantinedAt = quarantinedAt
        self.sha256 = sha256
        self.fileSize = fileSize
        self.originalPermissions = originalPermissions
        self.scanReportID = scanReportID
    }

    var originalURL: URL {
        URL(fileURLWithPath: originalPath)
    }

    var quarantinedURL: URL {
        URL(fileURLWithPath: quarantinedPath)
    }
}
