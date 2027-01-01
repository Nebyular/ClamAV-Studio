import Foundation

/// When definitions were last checked, shared by the app and the background
/// scanner so they don't both ask ClamAV's servers on the same day.
public struct DefinitionCheckStamp: Sendable {
    public static let interval: TimeInterval = 24 * 60 * 60
    private let url: URL

    public init(directory: URL) {
        url = directory.appendingPathComponent("last-check")
    }

    public var lastCheck: Date? {
        let values = try? url.resourceValues(forKeys: [.contentModificationDateKey])
        return values?.contentModificationDate
    }

    public func isDue(now: Date = Date()) -> Bool {
        guard let lastCheck else { return true }
        // A date in the future means the clock was changed.
        return now.timeIntervalSince(lastCheck) >= Self.interval || lastCheck > now
    }

    public func record() {
        try? Data().write(to: url, options: .atomic)
    }
}
