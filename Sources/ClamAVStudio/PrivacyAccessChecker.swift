import Foundation

enum FullDiskAccessState: Equatable {
    case granted
    case notGranted
    case unknown

    var displayName: String {
        switch self {
        case .granted:
            return "Full Disk Access is on"
        case .notGranted:
            return "Full Disk Access is off"
        case .unknown:
            return "Couldn't check Full Disk Access"
        }
    }

    var detail: String {
        switch self {
        case .granted:
            return "Scans can include Mail, Messages and other private data."
        case .notGranted:
            return "Scans skip Mail, Messages and some app data. Everything else works without it."
        case .unknown:
            return "This Mac has no Mail, Messages or Safari data to test with."
        }
    }
}

enum PrivacyAccessChecker {
    static func fullDiskAccessState(fileManager: FileManager = .default) -> FullDiskAccessState {
        let home = fileManager.homeDirectoryForCurrentUser
        let candidates = [
            home.appendingPathComponent("Library/Mail", isDirectory: true),
            home.appendingPathComponent("Library/Messages/chat.db"),
            home.appendingPathComponent("Library/Safari/History.db")
        ]

        guard let candidate = candidates.first(where: { fileManager.fileExists(atPath: $0.path) }) else {
            return .unknown
        }

        var isDirectory: ObjCBool = false
        _ = fileManager.fileExists(atPath: candidate.path, isDirectory: &isDirectory)
        if isDirectory.boolValue {
            return (try? fileManager.contentsOfDirectory(atPath: candidate.path)) != nil
                ? .granted
                : .notGranted
        }

        guard let handle = try? FileHandle(forReadingFrom: candidate) else {
            return .notGranted
        }
        try? handle.close()
        return .granted
    }
}
