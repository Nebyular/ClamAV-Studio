import ClamAVCore
import Darwin
import Foundation

enum QuarantineIntegrity: Equatable {
    case verified
    case legacyUnverified
    case changed
    case missing
}

struct QuarantineManager {
    var fileManager: FileManager = .default
    var storage: AppStorageStore = AppStorageStore()

    func quarantine(
        finding: ThreatFinding,
        scanReportID: UUID?
    ) throws -> QuarantineItem {
        let source = URL(fileURLWithPath: finding.filePath)
        guard fileManager.fileExists(atPath: source.path) else {
            throw ClamAVError.commandFailed("The selected finding no longer exists at its original path.")
        }

        let attributes = try fileManager.attributesOfItem(atPath: source.path)
        // attributesOfItem does not follow symlinks. Quarantining a link would
        // move the link but chmod its target, so links are refused.
        guard attributes[.type] as? FileAttributeType == .typeRegular else {
            throw ClamAVError.commandFailed("Only regular files can be quarantined. This item is a link, folder or special file.")
        }
        let originalPermissions = (attributes[.posixPermissions] as? NSNumber)?.intValue
        let fileSize = (attributes[.size] as? NSNumber)?.int64Value
        let sourceDigest = try FileDigest.sha256(of: source)
        let destination = try storage.quarantineDirectory()
            .appendingPathComponent("\(UUID().uuidString.lowercased()).quarantine")

        do {
            try fileManager.moveItem(at: source, to: destination)
            try fileManager.setAttributes(
                [.posixPermissions: 0o600],
                ofItemAtPath: destination.path
            )
            let destinationDigest = try FileDigest.sha256(of: destination)
            guard destinationDigest == sourceDigest else {
                throw ClamAVError.commandFailed("The quarantined copy did not match the original file.")
            }
        } catch {
            if fileManager.fileExists(atPath: destination.path),
               !fileManager.fileExists(atPath: source.path) {
                try? fileManager.moveItem(at: destination, to: source)
                if let originalPermissions {
                    try? fileManager.setAttributes(
                        [.posixPermissions: originalPermissions & 0o777],
                        ofItemAtPath: source.path
                    )
                }
            }
            throw error
        }

        return QuarantineItem(
            originalPath: source.path,
            quarantinedPath: destination.path,
            signature: finding.signature,
            sha256: sourceDigest,
            fileSize: fileSize,
            originalPermissions: originalPermissions,
            scanReportID: scanReportID
        )
    }

    func integrity(of item: QuarantineItem) -> QuarantineIntegrity {
        guard fileManager.fileExists(atPath: item.quarantinedPath) else {
            return .missing
        }
        guard let expected = item.sha256 else {
            return .legacyUnverified
        }
        guard let actual = try? FileDigest.sha256(of: item.quarantinedURL) else {
            return .changed
        }
        return actual == expected ? .verified : .changed
    }

    func restore(_ item: QuarantineItem, to destination: URL) throws {
        switch integrity(of: item) {
        case .verified, .legacyUnverified:
            break
        case .changed:
            throw ClamAVError.commandFailed("The quarantined file no longer matches its recorded checksum.")
        case .missing:
            throw ClamAVError.commandFailed("The quarantined file is missing.")
        }

        guard !fileManager.fileExists(atPath: destination.path) else {
            throw ClamAVError.commandFailed("A file already exists at the restore location.")
        }

        try fileManager.createDirectory(
            at: destination.deletingLastPathComponent(),
            withIntermediateDirectories: true
        )
        do {
            try fileManager.moveItem(at: item.quarantinedURL, to: destination)
            if let expectedDigest = item.sha256 {
                let restoredDigest = try FileDigest.sha256(of: destination)
                guard restoredDigest == expectedDigest else {
                    throw ClamAVError.commandFailed("The restored file failed its checksum check.")
                }
            }
            if let originalPermissions = item.originalPermissions {
                try fileManager.setAttributes(
                    [.posixPermissions: originalPermissions & 0o777],
                    ofItemAtPath: destination.path
                )
            }
            Self.markAsDownloaded(destination)
        } catch {
            if fileManager.fileExists(atPath: destination.path),
               !fileManager.fileExists(atPath: item.quarantinedPath) {
                try? fileManager.moveItem(at: destination, to: item.quarantinedURL)
                try? fileManager.setAttributes(
                    [.posixPermissions: 0o600],
                    ofItemAtPath: item.quarantinedPath
                )
            }
            throw error
        }
    }

    /// Adds the com.apple.quarantine flag, so Gatekeeper checks a restored
    /// app or script again before it can run.
    static func markAsDownloaded(_ url: URL) {
        let value = String(format: "0081;%08x;ClamAV Studio;", Int(Date().timeIntervalSince1970))
        _ = value.withCString { pointer in
            setxattr(url.path, "com.apple.quarantine", pointer, strlen(pointer), 0, XATTR_NOFOLLOW)
        }
    }

    func delete(_ item: QuarantineItem) throws {
        if fileManager.fileExists(atPath: item.quarantinedPath) {
            try fileManager.removeItem(at: item.quarantinedURL)
        }
    }
}
