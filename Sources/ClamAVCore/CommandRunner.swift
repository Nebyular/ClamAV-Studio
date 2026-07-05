import Foundation

public struct CommandResult: Equatable, Sendable {
    public var terminationStatus: Int32
    public var standardOutput: String
    public var standardError: String

    public init(
        terminationStatus: Int32,
        standardOutput: String,
        standardError: String
    ) {
        self.terminationStatus = terminationStatus
        self.standardOutput = standardOutput
        self.standardError = standardError
    }

    public var transcript: String {
        [standardOutput, standardError]
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
            .joined(separator: "\n")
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
        let processBox = LockedProcessBox()

        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                runProcess(
                    executable: executable,
                    arguments: arguments,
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
        processBox: LockedProcessBox,
        outputHandler: @escaping @Sendable (CommandOutputLine) -> Void,
        continuation: CheckedContinuation<CommandResult, Error>
    ) {
        let process = Process()
        let standardOutput = Pipe()
        let standardError = Pipe()
        let outputBuffer = LockedDataBuffer()
        let errorBuffer = LockedDataBuffer()
        let outputLines = LockedLineBuffer(channel: .standardOutput, outputHandler: outputHandler)
        let errorLines = LockedLineBuffer(channel: .standardError, outputHandler: outputHandler)

        process.executableURL = executable
        process.arguments = arguments
        process.standardOutput = standardOutput
        process.standardError = standardError
        processBox.set(process)

        standardOutput.fileHandleForReading.readabilityHandler = { handle in
            let data = handle.availableData
            outputBuffer.append(data)
            outputLines.append(data)
        }

        standardError.fileHandleForReading.readabilityHandler = { handle in
            let data = handle.availableData
            errorBuffer.append(data)
            errorLines.append(data)
        }

        process.terminationHandler = { terminatedProcess in
            standardOutput.fileHandleForReading.readabilityHandler = nil
            standardError.fileHandleForReading.readabilityHandler = nil
            outputLines.flush()
            errorLines.flush()
            processBox.clear()

            let result = CommandResult(
                terminationStatus: terminatedProcess.terminationStatus,
                standardOutput: String(data: outputBuffer.data, encoding: .utf8) ?? "",
                standardError: String(data: errorBuffer.data, encoding: .utf8) ?? ""
            )

            continuation.resume(returning: result)
        }

        do {
            try process.run()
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
    private var storage = Data()

    var data: Data {
        lock.lock()
        defer { lock.unlock() }
        return storage
    }

    func append(_ chunk: Data) {
        guard !chunk.isEmpty else { return }
        lock.lock()
        storage.append(chunk)
        lock.unlock()
    }
}

private final class LockedProcessBox: @unchecked Sendable {
    private let lock = NSLock()
    private var process: Process?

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

    func cancel() {
        lock.lock()
        let process = process
        lock.unlock()

        guard let process, process.isRunning else { return }
        process.terminate()
    }
}

private final class LockedLineBuffer: @unchecked Sendable {
    private let lock = NSLock()
    private let channel: CommandOutputChannel
    private let outputHandler: @Sendable (CommandOutputLine) -> Void
    private var pending = ""

    init(channel: CommandOutputChannel, outputHandler: @escaping @Sendable (CommandOutputLine) -> Void) {
        self.channel = channel
        self.outputHandler = outputHandler
    }

    func append(_ data: Data) {
        guard !data.isEmpty, let chunk = String(data: data, encoding: .utf8) else { return }

        let linesToEmit: [String]
        lock.lock()
        pending += chunk
        var parts = pending.components(separatedBy: .newlines)
        pending = parts.popLast() ?? ""
        linesToEmit = parts
        lock.unlock()

        for line in linesToEmit {
            let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { continue }
            outputHandler(CommandOutputLine(channel: channel, text: trimmed))
        }
    }

    func flush() {
        lock.lock()
        let line = pending.trimmingCharacters(in: .whitespacesAndNewlines)
        pending = ""
        lock.unlock()

        guard !line.isEmpty else { return }
        outputHandler(CommandOutputLine(channel: channel, text: line))
    }
}
