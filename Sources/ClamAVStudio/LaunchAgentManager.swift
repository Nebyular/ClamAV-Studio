import ClamAVCore
import Foundation

struct LaunchAgentStatus: Equatable {
    var isInstalled: Bool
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
        outputURL: URL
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
                outputURL: outputURL
            ),
            "StartInterval": max(schedule.intervalMinutes * 60, 60),
            "RunAtLoad": false,
            "StandardOutPath": logURL(for: schedule, suffix: "out").path,
            "StandardErrorPath": logURL(for: schedule, suffix: "err").path
        ]

        let data = try PropertyListSerialization.data(
            fromPropertyList: plist,
            format: .xml,
            options: 0
        )
        try data.write(to: plistURL, options: .atomic)
        return plistURL
    }

    func uninstall(schedule: ScanSchedule) throws {
        let url = try plistURL(for: schedule)
        if fileManager.fileExists(atPath: url.path) {
            try fileManager.removeItem(at: url)
        }
    }

    func label(for schedule: ScanSchedule) -> String {
        "io.github.nebyular.clamavstudio.schedule.\(schedule.id.uuidString.lowercased())"
    }

    private func programArguments(
        schedule: ScanSchedule,
        cliExecutable: URL,
        scannerExecutable: URL?,
        databasePath: URL?,
        clamdConfigPath: URL?,
        yaraRulesPath: URL?,
        outputURL: URL
    ) -> [String] {
        var arguments = [
            cliExecutable.path,
            "--target", schedule.targetPath,
            "--backend", schedule.backend.rawValue,
            "--profile", schedule.profile.rawValue,
            "--recursive", schedule.recursive ? "true" : "false",
            "--output", outputURL.path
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

        return library.appendingPathComponent("LaunchAgents", isDirectory: true)
    }

    private func logURL(for schedule: ScanSchedule, suffix: String) -> URL {
        URL(fileURLWithPath: NSTemporaryDirectory())
            .appendingPathComponent("\(label(for: schedule)).\(suffix).log")
    }
}
