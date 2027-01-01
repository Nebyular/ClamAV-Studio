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
        yaraRulesPath: URL?,
        outputDirectory: URL,
        notifyOnCompletion: Bool,
        notifyOnMalware: Bool,
        notifyOnFailure: Bool,
        backgroundOptions: BackgroundScanOptions = BackgroundScanOptions()
    ) throws -> URL {
        let plistURL = try plistURL(for: schedule)
        try fileManager.createDirectory(
            at: plistURL.deletingLastPathComponent(),
            withIntermediateDirectories: true
        )

        var plist: [String: Any] = [
            "Label": label(for: schedule),
            "ProgramArguments": programArguments(
                schedule: schedule,
                cliExecutable: cliExecutable,
                scannerExecutable: scannerExecutable,
                databasePath: databasePath,
                yaraRulesPath: yaraRulesPath,
                outputDirectory: outputDirectory,
                notifyOnCompletion: notifyOnCompletion,
                notifyOnMalware: notifyOnMalware,
                notifyOnFailure: notifyOnFailure,
                backgroundOptions: backgroundOptions
            ),
            "RunAtLoad": false,
            "ProcessType": "Background",
            "LowPriorityIO": true,
            "StandardOutPath": logURL(for: schedule, suffix: "out").path,
            "StandardErrorPath": logURL(for: schedule, suffix: "err").path
        ]

        // Calendar schedules use StartCalendarInterval: launchd runs a job
        // missed while the Mac slept once it wakes, so nothing is skipped.
        switch schedule.effectiveKind {
        case .interval:
            plist["StartInterval"] = max(schedule.intervalMinutes * 60, 60)
        case .daily:
            plist["StartCalendarInterval"] = ["Hour": schedule.hour ?? 2, "Minute": schedule.minute ?? 0]
        case .weekly:
            plist["StartCalendarInterval"] = [
                "Weekday": (schedule.weekday ?? 2) - 1,
                "Hour": schedule.hour ?? 2,
                "Minute": schedule.minute ?? 0
            ]
        }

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
            throw ClamAVError.commandFailed("This schedule isn't set to run in the background.")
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
        yaraRulesPath: URL?,
        outputDirectory: URL,
        notifyOnCompletion: Bool,
        notifyOnMalware: Bool,
        notifyOnFailure: Bool,
        backgroundOptions: BackgroundScanOptions
    ) -> [String] {
        var arguments = [
            cliExecutable.path,
            "--target", schedule.targetPath,
            "--backend", schedule.backend.rawValue,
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

        if let yaraRulesPath, schedule.backend == .yara {
            arguments.append(contentsOf: ["--yara-rules", yaraRulesPath.path])
        }

        arguments.append(contentsOf: ["--preset", schedule.effectivePreset.rawValue])
        arguments.append(contentsOf: ["--skip-cloud", backgroundOptions.skipCloudOnlyFiles ? "true" : "false"])
        arguments.append(contentsOf: ["--include-media", backgroundOptions.includeMediaLibraries ? "true" : "false"])
        arguments.append(contentsOf: ["--pause-on-battery", backgroundOptions.pauseOnBattery ? "true" : "false"])
        arguments.append(contentsOf: ["--size-limit", backgroundOptions.sizeLimit.rawValue])
        arguments.append(contentsOf: ["--warn-large-files", backgroundOptions.warnsAboutLargeFiles ? "true" : "false"])
        arguments.append(contentsOf: ["--unwanted-apps", backgroundOptions.detectsUnwantedApps ? "true" : "false"])
        if let allowedFiles = backgroundOptions.allowedFilesPath {
            arguments.append(contentsOf: ["--always-ignored", allowedFiles])
        }
        if let updater = backgroundOptions.updaterPath, let directory = backgroundOptions.freshclamDirectory {
            arguments.append(contentsOf: ["--updater", updater, "--freshclam-dir", directory])
        }
        if let engineSocket = backgroundOptions.engineSocketPath {
            arguments.append(contentsOf: ["--engine-socket", engineSocket])
        }
        for rule in backgroundOptions.userExclusions {
            arguments.append(contentsOf: ["--exclude", rule.pattern])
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
        // Drain the pipe before waiting: `launchctl print` can write more than
        // the pipe buffer holds, which would otherwise deadlock.
        let data = output.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        guard process.terminationStatus == 0 else {
            let message = String(decoding: data, as: UTF8.self)
                .trimmingCharacters(in: .whitespacesAndNewlines)
            throw ClamAVError.commandFailed(message.isEmpty ? "launchctl failed." : message)
        }
        return process.terminationStatus
    }
}

/// Options a background (LaunchAgent) scan should follow, captured when the
/// agent is installed and refreshed whenever the related settings change.
struct BackgroundScanOptions: Equatable {
    var skipCloudOnlyFiles = true
    var includeMediaLibraries = false
    var pauseOnBattery = true
    var userExclusions: [ExclusionRule] = []
    /// The app's engine socket. When the app is running with its engine loaded,
    /// the background scan uses it instead of starting clamscan.
    var engineSocketPath: String?
    var sizeLimit = ScanSizeLimit.standard
    var warnsAboutLargeFiles = false
    var detectsUnwantedApps = false
    var allowedFilesPath: String?
    /// Set when definitions should be updated before a scan. Nil leaves them alone.
    var updaterPath: String?
    var freshclamDirectory: String?
}
