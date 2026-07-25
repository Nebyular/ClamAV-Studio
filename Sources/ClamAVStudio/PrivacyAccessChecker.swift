import Foundation

enum FullDiskAccessState: Equatable {
    case granted
    case notGranted
    case unknown

    var displayName: String {
        switch self {
        case .granted:
            return "Full Disk Access available"
        case .notGranted:
            return "Full Disk Access not available"
        case .unknown:
            return "Full Disk Access not checked"
        }
    }

    var detail: String {
        switch self {
        case .granted:
            return "ClamAV Studio can inspect protected user data when you choose it."
        case .notGranted:
            return "Normal files still work. Enable Full Disk Access only when you need to scan protected Mail, Messages, backups, or other private data."
        case .unknown:
            return "macOS did not provide a protected location that could be tested."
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
