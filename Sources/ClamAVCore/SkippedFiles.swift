import Foundation

/// A scanner's message that it couldn't read one file.
///
/// Each tool words this its own way and none says reliably why, so the file
/// itself is checked: gone, off limits, or a real read problem.
struct ScannerReadError: Equatable {
    var item: UnreadableItem
    /// Whether the tool also counted it in its "Total errors" line.
    var isCountedInSummary: Bool

    private static let endings = [
        "Access denied", "Failed to open file", "Permission denied",
        "Operation not permitted", "No such file or directory"
    ]
    /// clamscan prints these for entries of a file list, without counting them.
    private static let uncounted = ["Permission denied", "Operation not permitted", "No such file or directory"]

    static func parse(_ raw: String, home: String) -> ScannerReadError? {
        let line = raw.trimmingCharacters(in: .whitespacesAndNewlines)

        let clamdscanPrefix = "ERROR: Can't access file "
        if line.hasPrefix(clamdscanPrefix) {
            return make(path: String(line.dropFirst(clamdscanPrefix.count)), message: "Can't access file", counted: true, home: home)
        }
        let yaraPrefix = "error scanning ", yaraSuffix = ": could not open file"
        if line.hasPrefix(yaraPrefix), line.hasSuffix(yaraSuffix) {
            let path = String(line.dropFirst(yaraPrefix.count).dropLast(yaraSuffix.count))
            return make(path: path, message: "could not open file", counted: false, home: home)
        }

        guard line.hasPrefix("/") else { return nil }
        let isError = line.hasSuffix(" ERROR")
        let body = isError ? String(line.dropLast(" ERROR".count)) : line
        guard isError || endings.contains(where: { body.hasSuffix(": " + $0) }) else { return nil }

        // Both the path and the message can contain ": ", so use the first
        // split that names something on disk.
        var splits: [(path: String, message: String)] = []
        var searchStart = body.startIndex
        while let separator = body.range(of: ": ", range: searchStart..<body.endIndex) {
            splits.append((String(body[..<separator.lowerBound]), String(body[separator.upperBound...])))
            searchStart = separator.upperBound
        }
        guard let fallback = splits.last else { return nil }
        let split = splits.first { probe($0.path) != ENOENT } ?? fallback
        let counted = isError || !uncounted.contains(split.message)
        return make(path: split.path, message: split.message, counted: counted, home: home)
    }

    private static func make(path: String, message: String, counted: Bool, home: String) -> ScannerReadError {
        let code = probe(path)
        // Readable by this app means the tool had some other trouble with it.
        let reason: UnreadableReason = code == 0 ? .other : .classify(errno: code, path: path, home: home)
        return ScannerReadError(
            item: UnreadableItem(path: path, reason: reason, message: reason == .other ? message : nil),
            isCountedInSummary: counted
        )
    }

    /// 0 when the file opens, otherwise errno.
    private static func probe(_ path: String) -> Int32 {
        let descriptor = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC)
        guard descriptor >= 0 else { return errno == ENOTDIR ? ENOENT : errno }
        close(descriptor)
        return 0
    }
}

extension ScanCoverage {
    /// Adds a command-line scanner's read errors. Returns the scan's total
    /// errors, keeping any the tool counted without naming a file.
    mutating func record(_ errors: [ScannerReadError], reportedErrors: Int?) -> Int {
        let named = errors.filter(\.isCountedInSummary).count
        for error in errors {
            recordUnreadable(error.item)
        }
        return max((reportedErrors ?? 0) - named, 0) + unreadableCount
    }
}
