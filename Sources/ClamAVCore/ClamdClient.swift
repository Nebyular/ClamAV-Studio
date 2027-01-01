import CClamdSocket
import Darwin
import Foundation

/// The verdict clamd returned for one file.
public enum ClamdVerdict: Equatable, Sendable {
    case clean
    case found(signature: String)
    case error(message: String)
}

/// A minimal client for clamd's local-socket protocol.
///
/// Files are opened by this process and handed to clamd with `zFILDES`
/// (descriptor passing). clamd therefore never needs its own access to the
/// user's protected folders: macOS privacy permissions stay attributed to
/// ClamAV Studio, and clamd only ever sees descriptors the app chose to open.
public struct ClamdClient: Sendable {
    public var socketPath: String
    public var receiveTimeoutSeconds: Int32

    public init(socketPath: String, receiveTimeoutSeconds: Int32 = 900) {
        self.socketPath = socketPath
        self.receiveTimeoutSeconds = receiveTimeoutSeconds
    }

    public func ping() -> Bool {
        (try? command("zPING")) == "PONG"
    }

    public func version() throws -> String {
        try command("zVERSION")
    }

    /// Asks clamd to reload its signature database (after freshclam).
    public func reload() throws -> String {
        try command("zRELOAD")
    }

    /// Scans an already-open file descriptor. The caller keeps ownership of `fd`.
    /// A large file can take minutes, so `isCancelled` is checked while waiting.
    public func scan(fileDescriptor fd: Int32, isCancelled: () -> Bool = { false }) throws -> ClamdVerdict {
        let sock = try connect()
        defer { Darwin.close(sock) }

        try send(sock, "zFILDES")
        guard clamd_send_fd(sock, fd) == 0 else {
            throw ClamdClientError.io("Couldn't pass the file to the engine", errno)
        }
        try waitForReply(sock, isCancelled: isCancelled)
        return Self.parseVerdict(try readReply(sock))
    }

    /// Opens `path` without following a final symlink and scans it.
    public func scan(path: String) throws -> ClamdVerdict {
        let fd = Darwin.open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else {
            throw ClamdClientError.unreadable(path: path, errno: errno)
        }
        defer { Darwin.close(fd) }
        return try scan(fileDescriptor: fd)
    }

    /// Parses replies such as `fd[12]: OK`, `fd[12]: Eicar-Test-Signature FOUND`
    /// and `fd[12]: Can't open file ERROR`.
    public static func parseVerdict(_ reply: String) -> ClamdVerdict {
        let body: Substring
        if let separator = reply.range(of: ": ") {
            body = reply[separator.upperBound...]
        } else {
            body = Substring(reply)
        }
        let trimmed = body.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed == "OK" {
            return .clean
        }
        if trimmed.hasSuffix(" FOUND") {
            return .found(signature: String(trimmed.dropLast(" FOUND".count)))
        }
        if trimmed.hasSuffix(" ERROR") {
            return .error(message: String(trimmed.dropLast(" ERROR".count)))
        }
        return .error(message: trimmed.isEmpty ? "The engine returned no answer." : trimmed)
    }

    // MARK: - Transport

    private func command(_ text: String) throws -> String {
        let sock = try connect()
        defer { Darwin.close(sock) }
        try send(sock, text)
        return try readReply(sock)
    }

    private func connect() throws -> Int32 {
        let sock = clamd_connect(socketPath, receiveTimeoutSeconds)
        guard sock >= 0 else {
            throw ClamdClientError.io("Couldn't connect to the engine", errno)
        }
        return sock
    }

    private func send(_ sock: Int32, _ text: String) throws {
        var bytes = Array(text.utf8)
        bytes.append(0)
        let status = bytes.withUnsafeBytes { buffer in
            clamd_write_all(sock, buffer.baseAddress, buffer.count)
        }
        guard status == 0 else {
            throw ClamdClientError.io("Lost contact with the engine", errno)
        }
    }

    private func waitForReply(_ sock: Int32, isCancelled: () -> Bool) throws {
        let deadline = Date().addingTimeInterval(TimeInterval(receiveTimeoutSeconds))
        var event = pollfd(fd: sock, events: Int16(POLLIN), revents: 0)
        while true {
            let ready = poll(&event, 1, 250)
            if ready > 0 { return }
            if ready < 0, errno != EINTR {
                throw ClamdClientError.io("Lost contact with the engine", errno)
            }
            if isCancelled() { throw CancellationError() }
            if Date() > deadline {
                throw ClamdClientError.io("The engine didn't answer in time", ETIMEDOUT)
            }
        }
    }

    private func readReply(_ sock: Int32) throws -> String {
        var reply = [UInt8]()
        var byte: UInt8 = 0
        while true {
            let count = Darwin.read(sock, &byte, 1)
            if count == 1 {
                if byte == 0 { break }
                reply.append(byte)
                if reply.count > 65_536 { break }
                continue
            }
            if count == 0 { break }
            if errno == EINTR { continue }
            throw ClamdClientError.io("The engine didn't answer in time", errno)
        }
        return String(decoding: reply, as: UTF8.self)
            .trimmingCharacters(in: .whitespacesAndNewlines)
    }
}

public enum ClamdClientError: LocalizedError, Equatable, Sendable {
    case io(String, Int32)
    case unreadable(path: String, errno: Int32)

    public var errorDescription: String? {
        switch self {
        case .io(let message, let code):
            return "\(message): \(String(cString: strerror(code)))."
        case .unreadable(let path, let code):
            return "\(URL(fileURLWithPath: path).lastPathComponent): \(UnreadableReason(errno: code).displayText)"
        }
    }
}

/// Why a file or folder could not be read, in user-facing terms.
public enum UnreadableReason: String, Codable, Equatable, Sendable {
    case permission
    /// macOS keeps this private (app data, other services' temp files).
    /// Readable only with Full Disk Access; not something the user blocked.
    case protectedByMacOS
    case missing
    case other

    /// Tells a folder the user can grant (Desktop, Downloads, a chosen folder)
    /// apart from macOS-private data that every Mac refuses without Full Disk Access.
    public static func classify(errno code: Int32, path: String, home: String) -> UnreadableReason {
        let base = UnreadableReason(errno: code)
        guard base == .permission else { return base }
        // Apple services' own folders, wherever they live.
        if path.contains("/com.apple.") {
            return .protectedByMacOS
        }
        let privatePrefixes = [
            home + "/Library/",
            "/private/var/db/",
            "/Library/Application Support/com.apple."
        ]
        if privatePrefixes.contains(where: path.hasPrefix) {
            return .protectedByMacOS
        }
        // Other users' and services' temporary folders. This user's own
        // temporary folder is treated like any other folder.
        if path.hasPrefix("/private/var/folders/") || path.hasPrefix("/var/folders/") {
            // /var is a symlink to /private/var; compare without the prefix.
            func normalized(_ value: String) -> String {
                value.hasPrefix("/private/") ? String(value.dropFirst("/private".count)) : value
            }
            let ownTemp = normalized(FileManager.default.temporaryDirectory.resolvingSymlinksInPath().path)
            return normalized(path).hasPrefix(ownTemp) ? .permission : .protectedByMacOS
        }
        return .permission
    }

    public init(errno code: Int32) {
        switch code {
        case EACCES, EPERM:
            self = .permission
        case ENOENT, ENOTDIR:
            self = .missing
        default:
            self = .other
        }
    }

    public var displayText: String {
        switch self {
        case .permission:
            return "macOS didn't let ClamAV Studio read it."
        case .protectedByMacOS:
            return "Needs Full Disk Access."
        case .missing:
            return "It was gone before it could be checked."
        case .other:
            return "It couldn't be read."
        }
    }
}
