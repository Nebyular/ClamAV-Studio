import Foundation

struct QuarantineItem: Identifiable, Codable, Equatable {
    var id: UUID
    var originalPath: String
    var quarantinedPath: String
    var signature: String
    var quarantinedAt: Date

    init(
        id: UUID = UUID(),
        originalPath: String,
        quarantinedPath: String,
        signature: String,
        quarantinedAt: Date = Date()
    ) {
        self.id = id
        self.originalPath = originalPath
        self.quarantinedPath = quarantinedPath
        self.signature = signature
        self.quarantinedAt = quarantinedAt
    }

    var originalURL: URL {
        URL(fileURLWithPath: originalPath)
    }

    var quarantinedURL: URL {
        URL(fileURLWithPath: quarantinedPath)
    }
}
