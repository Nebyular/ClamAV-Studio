import Foundation

public struct CommandResult: Equatable, Sendable {
    public var terminationStatus: Int32
    public var standardOutput: String
    public var standardError: String
    public var standardOutputWasTruncated: Bool
    public var standardErrorWasTruncated: Bool

    public init(
        terminationStatus: Int32,
        standardOutput: String,
        standardError: String,
        standardOutputWasTruncated: Bool = false,
        standardErrorWasTruncated: Bool = false
    ) {
        self.terminationStatus = terminationStatus
        self.standardOutput = standardOutput
        self.standardError = standardError
        self.standardOutputWasTruncated = standardOutputWasTruncated
        self.standardErrorWasTruncated = standardErrorWasTruncated
    }

    public var transcript: String {
        var sections = [standardOutput, standardError]
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        if standardOutputWasTruncated || standardErrorWasTruncated {
            sections.insert("[Earlier command output was omitted to keep this report responsive.]", at: 0)
        }
        return sections.joined(separator: "\n")
    }

    public var transcriptWasTruncated: Bool {
        standardOutputWasTruncated || standardErrorWasTruncated
    }
}

public enum CommandOutputChannel: String, Sendable {
    case standardOutput
    case standardError
}

public struct CommandOutputLine: Equatable, Sendable {
    public var channel: CommandOutputChannel
    public var text: String

    public init(channel: CommandOutputChannel, text: String) {
        self.channel = channel
        self.text = text
    }
}

public protocol CommandRunning: Sendable {
    func run(executable: URL, arguments: [String]) async throws -> CommandResult
    func runStreaming(
        executable: URL,
        arguments: [String],
        outputHandler: @escaping @Sendable (CommandOutputLine) -> Void
    ) async throws -> CommandResult
    func runStreaming(
        executable: URL,
        arguments: [String],
        qualityOfService: QualityOfService,
        outputHandler: @escaping @Sendable (CommandOutputLine) -> Void
    ) async throws -> CommandResult
}

public extension CommandRunning {
    func runStreaming(
        executable: URL,
        arguments: [String],
        qualityOfService _: QualityOfService,
        outputHandler: @escaping @Sendable (CommandOutputLine) -> Void
    ) async throws -> CommandResult {
        try await runStreaming(executable: executable, arguments: arguments, outputHandler: outputHandler)
    }
}

public struct ProcessCommandRunner: CommandRunning {
    public init() {}

    public func run(executable: URL, arguments: [String]) async throws -> CommandResult {
        try await runStreaming(executable: executable, arguments: arguments) { _ in }
    }

    public func runStreaming(
        executable: URL,
        arguments: [String],
        outputHandler: @escaping @Sendable (CommandOutputLine) -> Void
    ) async throws -> CommandResult {
        try await runStreaming(
            executable: executable,
            arguments: arguments,
            qualityOfService: .default,
            outputHandler: outputHandler
        )
    }

    public func runStreaming(
        executable: URL,
        arguments: [String],
        qualityOfService: QualityOfService,
        outputHandler: @escaping @Sendable (CommandOutputLine) -> Void
    ) async throws -> CommandResult {
        let processBox = LockedProcessBox()

        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                runProcess(
                    executable: executable,
                    arguments: arguments,
                    qualityOfService: qualityOfService,
                    processBox: processBox,
                    outputHandler: outputHandler,
                    continuation: continuation
                )
            }
        } onCancel: {
            processBox.cancel()
        }
    }

    private func runProcess(
        executable: URL,
        arguments: [String],
        qualityOfService: QualityOfService,
        processBox: LockedProcessBox,
        outputHandler: @escaping @Sendable (CommandOutputLine) -> Void,
        continuation: CheckedContinuation<CommandResult, Error>
    ) {
        let process = Process()
        let standardOutput = Pipe()
        let standardError = Pipe()
        let outputBuffer = LockedDataBuffer(limit: 1_048_576)
        let errorBuffer = LockedDataBuffer(limit: 1_048_576)
        let outputLines = LockedLineBuffer(channel: .standardOutput, outputHandler: outputHandler)
        let errorLines = LockedLineBuffer(channel: .standardError, outputHandler: outputHandler)

        process.executableURL = executable
        process.arguments = arguments
        process.qualityOfService = qualityOfService
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = standardOutput
        process.standardError = standardError
        processBox.set(process)

        // All reads happen on one serial queue, so the final drain in the
        // termination handler cannot interleave with a late readability callback.
        let readQueue = DispatchQueue(label: "io.github.nebyular.clamavstudio.command-output")

        standardOutput.fileHandleForReading.readabilityHandler = { handle in
            let data = handle.availableData
            readQueue.sync {
                outputBuffer.append(data)
                outputLines.append(data)
            }
        }

        standardError.fileHandleForReading.readabilityHandler = { handle in
            let data = handle.availableData
            readQueue.sync {
                errorBuffer.append(data)
                errorLines.append(data)
            }
        }

        process.terminationHandler = { terminatedProcess in
            standardOutput.fileHandleForReading.readabilityHandler = nil
            standardError.fileHandleForReading.readabilityHandler = nil

            let (remainingOutput, remainingError) = readQueue.sync {
                (
                    standardOutput.fileHandleForReading.readDataToEndOfFile(),
                    standardError.fileHandleForReading.readDataToEndOfFile()
                )
            }
            outputBuffer.append(remainingOutput)
            errorBuffer.append(remainingError)
            outputLines.append(remainingOutput)
            errorLines.append(remainingError)
            outputLines.flush()
            errorLines.flush()
            processBox.clear()

            let result = CommandResult(
                terminationStatus: terminatedProcess.terminationStatus,
                standardOutput: String(decoding: outputBuffer.data, as: UTF8.self),
                standardError: String(decoding: errorBuffer.data, as: UTF8.self),
                standardOutputWasTruncated: outputBuffer.wasTruncated,
                standardErrorWasTruncated: errorBuffer.wasTruncated
            )

            continuation.resume(returning: result)
        }

        do {
            try process.run()
            if processBox.shouldCancel {
                process.terminate()
            }
        } catch {
            standardOutput.fileHandleForReading.readabilityHandler = nil
            standardError.fileHandleForReading.readabilityHandler = nil
            processBox.clear()
            continuation.resume(throwing: error)
        }
    }
}

private final class LockedDataBuffer: @unchecked Sendable {
    private let lock = NSLock()
    private let limit: Int
    private var storage = Data()
    private var truncated = false

    init(limit: Int) {
        self.limit = max(limit, 1)
    }

    var data: Data {
        lock.lock()
        defer { lock.unlock() }
        return storage
    }

    var wasTruncated: Bool {
        lock.lock()
        defer { lock.unlock() }
        return truncated
    }

    func append(_ chunk: Data) {
        guard !chunk.isEmpty else { return }
        lock.lock()
        if chunk.count >= limit {
            storage = Data(chunk.suffix(limit))
            truncated = true
        } else {
            let overflow = storage.count + chunk.count - limit
            if overflow > 0 {
                storage.removeFirst(overflow)
                truncated = true
            }
            storage.append(chunk)
        }
        lock.unlock()
    }
}

private final class LockedProcessBox: @unchecked Sendable {
    private let lock = NSLock()
    private var process: Process?
    private var cancellationRequested = false

    func set(_ process: Process) {
        lock.lock()
        self.process = process
        lock.unlock()
    }

    func clear() {
        lock.lock()
        process = nil
        lock.unlock()
    }

    var shouldCancel: Bool {
        lock.lock()
        defer { lock.unlock() }
        return cancellationRequested
    }

    func cancel() {
        lock.lock()
        cancellationRequested = true
        let process = process
        lock.unlock()

        guard let process, process.isRunning else { return }
        process.terminate()

        // Escalate if the tool ignores SIGTERM, so Stop always stops.
        let pid = process.processIdentifier
        DispatchQueue.global().asyncAfter(deadline: .now() + 3) { [weak process] in
            guard let process, process.isRunning, process.processIdentifier == pid else { return }
            kill(pid, SIGKILL)
        }
    }
}

private final class LockedLineBuffer: @unchecked Sendable {
    private let lock = NSLock()
    private let channel: CommandOutputChannel
    private let outputHandler: @Sendable (CommandOutputLine) -> Void
    private var pending = Data()

    init(channel: CommandOutputChannel, outputHandler: @escaping @Sendable (CommandOutputLine) -> Void) {
        self.channel = channel
        self.outputHandler = outputHandler
    }

    func append(_ data: Data) {
        guard !data.isEmpty else { return }

        let linesToEmit: [String]
        lock.lock()
        pending.append(data)
        var lines: [String] = []
        while let newline = pending.firstIndex(of: 0x0A) {
            let lineData = pending[..<newline]
            lines.append(String(decoding: lineData, as: UTF8.self))
            pending.removeSubrange(...newline)
        }
        if pending.count > 65_536 {
            lines.append(String(decoding: pending.prefix(65_536), as: UTF8.self))
            pending.removeFirst(65_536)
        }
        linesToEmit = lines
        lock.unlock()

        for line in linesToEmit {
            let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { continue }
            outputHandler(CommandOutputLine(channel: channel, text: trimmed))
        }
    }

    func flush() {
        lock.lock()
        let line = String(decoding: pending, as: UTF8.self)
            .trimmingCharacters(in: .whitespacesAndNewlines)
        pending.removeAll(keepingCapacity: false)
        lock.unlock()

        guard !line.isEmpty else { return }
        outputHandler(CommandOutputLine(channel: channel, text: line))
    }
}
