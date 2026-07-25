import ClamAVCore
import Darwin
import Foundation

struct LaunchAgentStatus: Equatable {
    var isInstalled: Bool
    var isLoaded: Bool
    var plistURL: URL
}

struct LaunchAgentManager {
    var fileManager: FileManager = .default

    // Each exported schedule gets a normal per-user LaunchAgent. The app does
    // not install a hidden global service or require administrator privileges.
    func status(for schedule: ScanSchedule) throws -> LaunchAgentStatus {
        let url = try plistURL(for: schedule)
        return LaunchAgentStatus(
            isInstalled: fileManager.fileExists(atPath: url.path),
            isLoaded: launchctlStatus(arguments: ["print", serviceTarget(for: schedule)]) == 0,
            plistURL: url
        )
    }

    func install(
        schedule: ScanSchedule,
        cliExecutable: URL,
        scannerExecutable: URL?,
        databasePath: URL?,
        clamdConfigPath: URL?,
        yaraRulesPath: URL?,
        outputDirectory: URL,
        notifyOnCompletion: Bool,
        notifyOnMalware: Bool,
        notifyOnFailure: Bool
    ) throws -> URL {
        let plistURL = try plistURL(for: schedule)
        try fileManager.createDirectory(
            at: plistURL.deletingLastPathComponent(),
            withIntermediateDirectories: true
        )

        let plist: [String: Any] = [
            "Label": label(for: schedule),
            "ProgramArguments": programArguments(
                schedule: schedule,
                cliExecutable: cliExecutable,
                scannerExecutable: scannerExecutable,
                databasePath: databasePath,
                clamdConfigPath: clamdConfigPath,
                yaraRulesPath: yaraRulesPath,
                outputDirectory: outputDirectory,
                notifyOnCompletion: notifyOnCompletion,
                notifyOnMalware: notifyOnMalware,
                notifyOnFailure: notifyOnFailure
            ),
            "StartInterval": max(schedule.intervalMinutes * 60, 60),
            "RunAtLoad": false,
            "ProcessType": "Background",
            "LowPriorityIO": true,
            "StandardOutPath": logURL(for: schedule, suffix: "out").path,
            "StandardErrorPath": logURL(for: schedule, suffix: "err").path
        ]

        let data = try PropertyListSerialization.data(
            fromPropertyList: plist,
            format: .xml,
            options: 0
        )
        try data.write(to: plistURL, options: .atomic)
        try fileManager.setAttributes(
            [.posixPermissions: 0o600],
            ofItemAtPath: plistURL.path
        )
        return plistURL
    }

    func load(schedule: ScanSchedule) throws {
        let status = try status(for: schedule)
        guard status.isInstalled else {
            throw ClamAVError.commandFailed("The background schedule is not installed.")
        }
        if status.isLoaded {
            try unload(schedule: schedule)
        }
        try runLaunchctl(arguments: ["bootstrap", "gui/\(getuid())", status.plistURL.path])
        try runLaunchctl(arguments: ["enable", serviceTarget(for: schedule)])
    }

    func unload(schedule: ScanSchedule) throws {
        let status = try status(for: schedule)
        guard status.isLoaded else { return }
        try runLaunchctl(arguments: ["bootout", serviceTarget(for: schedule)])
    }

    func uninstall(schedule: ScanSchedule) throws {
        try unload(schedule: schedule)
        let url = try plistURL(for: schedule)
        if fileManager.fileExists(atPath: url.path) {
            try fileManager.removeItem(at: url)
        }
    }

    func label(for schedule: ScanSchedule) -> String {
        "io.github.nebyular.clamavstudio.schedule.\(schedule.id.uuidString.lowercased())"
    }

    func serviceTarget(for schedule: ScanSchedule) -> String {
        "gui/\(getuid())/\(label(for: schedule))"
    }

    private func programArguments(
        schedule: ScanSchedule,
        cliExecutable: URL,
        scannerExecutable: URL?,
        databasePath: URL?,
        clamdConfigPath: URL?,
        yaraRulesPath: URL?,
        outputDirectory: URL,
        notifyOnCompletion: Bool,
        notifyOnMalware: Bool,
        notifyOnFailure: Bool
    ) -> [String] {
        var arguments = [
            cliExecutable.path,
            "--target", schedule.targetPath,
            "--backend", schedule.backend.rawValue,
            "--profile", schedule.profile.rawValue,
            "--recursive", schedule.recursive ? "true" : "false",
            "--schedule-id", schedule.id.uuidString,
            "--output-dir", outputDirectory.path,
            "--notify-complete", notifyOnCompletion ? "true" : "false",
            "--notify-malware", notifyOnMalware ? "true" : "false",
            "--notify-failure", notifyOnFailure ? "true" : "false"
        ]

        if let scannerExecutable {
            arguments.append(contentsOf: ["--scanner", scannerExecutable.path])
        }

        if let databasePath {
            arguments.append(contentsOf: ["--database", databasePath.path])
        }

        if let clamdConfigPath, schedule.backend == .clamdscan {
            arguments.append(contentsOf: ["--clamd-config", clamdConfigPath.path])
        }

        if let yaraRulesPath, schedule.backend == .yara {
            arguments.append(contentsOf: ["--yara-rules", yaraRulesPath.path])
        }

        return arguments
    }

    private func plistURL(for schedule: ScanSchedule) throws -> URL {
        try launchAgentsDirectory()
            .appendingPathComponent("\(label(for: schedule)).plist")
    }

    private func launchAgentsDirectory() throws -> URL {
        guard let library = fileManager.urls(for: .libraryDirectory, in: .userDomainMask).first else {
            throw CocoaError(.fileNoSuchFile)
        }

        let directory = library.appendingPathComponent("LaunchAgents", isDirectory: true)
        try fileManager.createDirectory(at: directory, withIntermediateDirectories: true)
        return directory
    }

    private func logURL(for schedule: ScanSchedule, suffix: String) -> URL {
        let base = fileManager.urls(for: .libraryDirectory, in: .userDomainMask).first
            ?? URL(fileURLWithPath: NSTemporaryDirectory())
        let directory = base
            .appendingPathComponent("Logs", isDirectory: true)
            .appendingPathComponent("ClamAV Studio", isDirectory: true)
        try? fileManager.createDirectory(
            at: directory,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        return directory.appendingPathComponent("\(label(for: schedule)).\(suffix).log")
    }

    private func launchctlStatus(arguments: [String]) -> Int32 {
        (try? runLaunchctl(arguments: arguments)) ?? -1
    }

    @discardableResult
    private func runLaunchctl(arguments: [String]) throws -> Int32 {
        let process = Process()
        let output = Pipe()
        process.executableURL = URL(fileURLWithPath: "/bin/launchctl")
        process.arguments = arguments
        process.standardOutput = output
        process.standardError = output

        try process.run()
        process.waitUntilExit()
        guard process.terminationStatus == 0 else {
            let data = output.fileHandleForReading.readDataToEndOfFile()
            let message = String(decoding: data, as: UTF8.self)
                .trimmingCharacters(in: .whitespacesAndNewlines)
            throw ClamAVError.commandFailed(message.isEmpty ? "launchctl failed." : message)
        }
        return process.terminationStatus
    }
}
