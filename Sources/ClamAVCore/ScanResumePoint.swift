import CryptoKit
import Foundation

/// The files a stopped Full Scan already found clean, so it can carry on later.
///
/// Each file is kept as eight bytes of a hash of its path, size and change
/// time. A file that is edited, replaced or moved no longer matches and is
/// scanned again. macOS sets the change time itself, so it can't be faked by
/// changing a file's modification date.
public final class ScanResumePoint: @unchecked Sendable {
    /// Definitions move on, so an old resume point isn't worth much.
    public static let maximumAge: TimeInterval = 7 * 24 * 60 * 60

    public let startedAt: Date
    private let lock = NSLock()
    private var keys: Set<UInt64>

    public init(startedAt: Date = Date()) {
        self.startedAt = startedAt
        keys = []
    }

    private init(startedAt: Date, keys: Set<UInt64>) {
        self.startedAt = startedAt
        self.keys = keys
    }

    public var count: Int {
        lock.lock(); defer { lock.unlock() }
        return keys.count
    }

    public func contains(_ file: EnumeratedFile) -> Bool {
        let key = Self.key(for: file)
        lock.lock(); defer { lock.unlock() }
        return keys.contains(key)
    }

    func record(_ file: EnumeratedFile) {
        let key = Self.key(for: file)
        lock.lock(); keys.insert(key); lock.unlock()
    }

    static func key(for file: EnumeratedFile) -> UInt64 {
        let digest = SHA256.hash(data: Data("\(file.path)\n\(file.size)\n\(file.changedAt)".utf8))
        return digest.prefix(8).reduce(0) { $0 << 8 | UInt64($1) }
    }

    // MARK: - Storage

    private static let magic: UInt64 = 0x4353_5245_5355_4D31 // "CSRESUM1"

    public func save(to url: URL) throws {
        lock.lock()
        let words = [Self.magic, startedAt.timeIntervalSince1970.bitPattern] + Array(keys)
        lock.unlock()
        let data = words.withUnsafeBytes { Data($0) }
        try data.write(to: url, options: .atomic)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
    }

    /// Nil when there is nothing to resume, or it is too old or damaged.
    public static func load(from url: URL, now: Date = Date()) -> ScanResumePoint? {
        guard let data = try? Data(contentsOf: url), data.count > 16, data.count % 8 == 0 else { return nil }
        let words = data.withUnsafeBytes { raw in
            (0..<raw.count / 8).map { raw.loadUnaligned(fromByteOffset: $0 * 8, as: UInt64.self) }
        }
        let startedAt = Date(timeIntervalSince1970: Double(bitPattern: words[1]))
        let age = now.timeIntervalSince(startedAt)
        guard words[0] == magic, age >= 0, age < maximumAge else { return nil }
        return ScanResumePoint(startedAt: startedAt, keys: Set(words.dropFirst(2)))
    }
}
