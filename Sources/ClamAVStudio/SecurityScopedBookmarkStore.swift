import Foundation

struct SecurityScopedBookmarkStore {
    enum Key: String {
        case scanTarget
        case databaseDirectory
        case yaraRulesDirectory
        case watchedFolder
    }

    var defaults: UserDefaults = .standard

    // Store only user-selected paths that need to survive relaunches. Scans
    // still call startAccessingSecurityScopedResource before touching them.
    func save(_ url: URL, for key: Key) {
        guard let data = try? url.bookmarkData(
            options: .withSecurityScope,
            includingResourceValuesForKeys: nil,
            relativeTo: nil
        ) else {
            return
        }

        defaults.set(data, forKey: defaultsKey(for: key))
    }

    func resolve(_ key: Key) -> URL? {
        guard let data = defaults.data(forKey: defaultsKey(for: key)) else {
            return nil
        }

        var isStale = false
        guard let url = try? URL(
            resolvingBookmarkData: data,
            options: [.withSecurityScope],
            relativeTo: nil,
            bookmarkDataIsStale: &isStale
        ) else {
            return nil
        }

        if isStale {
            save(url, for: key)
        }

        return url
    }

    func clear(_ key: Key) {
        defaults.removeObject(forKey: defaultsKey(for: key))
    }

    private func defaultsKey(for key: Key) -> String {
        "securityScopedBookmark.\(key.rawValue)"
    }
}
