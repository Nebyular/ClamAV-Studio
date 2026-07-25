import ClamAVCore
import Foundation

@main
struct ClamAVStudioCLI {
    static func main() async {
        let arguments = Array(CommandLine.arguments.dropFirst())

        guard let target = value(after: "--target", in: arguments) else {
            fputs("Missing --target\n", stderr)
            exit(64)
        }

        let backend = ScanBackend(rawValue: value(after: "--backend", in: arguments) ?? "clamscan") ?? .clamscan
        let profile = ScanProfile(rawValue: value(after: "--profile", in: arguments) ?? "balanced") ?? .balanced
        let recursive = value(after: "--recursive", in: arguments) != "false"
        let scannerPath = value(after: "--scanner", in: arguments)
        let databasePath = value(after: "--database", in: arguments)
        let clamdConfigPath = value(after: "--clamd-config", in: arguments)
        let yaraRules = value(after: "--yara-rules", in: arguments)
        let scheduleID = value(after: "--schedule-id", in: arguments).flatMap(UUID.init(uuidString:))
        let notifyOnCompletion = value(after: "--notify-complete", in: arguments) != "false"
        let notifyOnMalware = value(after: "--notify-malware", in: arguments) != "false"
        let notifyOnFailure = value(after: "--notify-failure", in: arguments) != "false"
        let outputDirectory = value(after: "--output-dir", in: arguments)
            .map(URL.init(fileURLWithPath:))
            ?? value(after: "--output", in: arguments)
                .map(URL.init(fileURLWithPath:))?
                .deletingLastPathComponent()
                .appendingPathComponent("Reports", isDirectory: true)
        let targetURL = URL(fileURLWithPath: target)
        let startedAt = Date()

        let service = ClamAVService()
        let installation = await service.detectInstallation(
            scannerOverride: scannerPath.map(URL.init(fileURLWithPath:)),
            daemonScannerOverride: scannerPath.map(URL.init(fileURLWithPath:)),
            updaterOverride: nil,
            yaraOverride: scannerPath.map(URL.init(fileURLWithPath:)),
            databaseOverride: databasePath.map(URL.init(fileURLWithPath:))
        )

        do {
            var report: ScanReport
            if backend == .yara {
                guard let scanner = scannerPath.map(URL.init(fileURLWithPath:)) ?? installation.yara else {
                    throw ClamAVError.scannerUnavailable
                }
                guard let yaraRules else {
                    throw ClamAVError.commandFailed("Missing --yara-rules")
                }
                let ruleFiles = try await service.validateYaraRules(
                    source: URL(fileURLWithPath: yaraRules),
                    executable: scanner
                )
                report = try await service.scanYara(
                    target: targetURL,
                    options: YaraScanOptions(ruleFiles: ruleFiles, recursive: recursive),
                    executable: scanner
                ) { line in
                    if case .output(let output) = line {
                        print(output)
                    }
                }
            } else {
                guard let scanner = scannerPath.map(URL.init(fileURLWithPath:)) ?? installation.executable(for: backend) else {
                    throw ClamAVError.scannerUnavailable
                }
                report = try await service.scanStreaming(
                    target: targetURL,
                    options: ScanOptions(
                        profile: profile,
                        recursive: recursive,
                        databasePath: databasePath.map(URL.init(fileURLWithPath:)),
                        clamdConfigPath: clamdConfigPath.map(URL.init(fileURLWithPath:)),
                        streamCleanFiles: false
                    ),
                    scanner: scanner,
                    backend: backend
                ) { line in
                    if case .output(let output) = line {
                        print(output)
                    }
                }
            }

            report.source = "Background schedule"
            report.scheduleID = scheduleID

            if let outputDirectory {
                try ScanReportStore(directory: outputDirectory).save(report)
            }

            let shouldNotify: Bool
            switch report.outcome {
            case .noThreatsFound:
                shouldNotify = notifyOnCompletion
            case .threatsFound:
                shouldNotify = notifyOnMalware
            case .incomplete, .failed:
                shouldNotify = notifyOnFailure
            }
            if shouldNotify {
                sendNotification(for: report)
            }
            exit(report.completedSuccessfully ? 0 : Int32(report.terminationStatus))
        } catch {
            // Persist background failures too. Otherwise a missing scanner,
            // invalid YARA rule, or inaccessible target is visible only in a
            // launchd log and the app's History misleadingly stays silent.
            let report = ScanReport(
                target: targetURL,
                profile: profile,
                backend: backend,
                startedAt: startedAt,
                endedAt: Date(),
                terminationStatus: 2,
                findings: [],
                summary: ScanSummary(totalErrors: 1),
                transcript: error.localizedDescription,
                source: "Background schedule",
                scheduleID: scheduleID
            )
            if let outputDirectory {
                try? ScanReportStore(directory: outputDirectory).save(report)
            }
            if notifyOnFailure {
                sendNotification(for: report)
            }
            fputs("\(error.localizedDescription)\n", stderr)
            exit(1)
        }
    }

    private static func value(after flag: String, in arguments: [String]) -> String? {
        guard let index = arguments.firstIndex(of: flag) else { return nil }
        let valueIndex = arguments.index(after: index)
        guard valueIndex < arguments.endIndex else { return nil }
        return arguments[valueIndex]
    }

    private static func sendNotification(for report: ScanReport) {
        let title: String
        switch report.outcome {
        case .noThreatsFound:
            title = "Scheduled Scan Complete"
        case .threatsFound:
            title = "Malware Found"
        case .incomplete:
            title = "Scheduled Scan Incomplete"
        case .failed:
            title = "Scheduled Scan Failed"
        }

        let duration = report.endedAt.timeIntervalSince(report.startedAt)
            .formatted(.number.precision(.fractionLength(1)))
        let body = "\(report.target.lastPathComponent): \(report.outcome.displayName.lowercased()) in \(duration)s."
        let appExecutable = URL(fileURLWithPath: CommandLine.arguments[0])
            .deletingLastPathComponent()
            .appendingPathComponent("ClamAVStudio")
        guard FileManager.default.isExecutableFile(atPath: appExecutable.path) else {
            fputs("Notification delivery failed: ClamAV Studio app executable was not found.\n", stderr)
            return
        }

        let process = Process()
        process.executableURL = appExecutable
        process.arguments = [
            "--deliver-scheduled-notification",
            "--notification-title", title,
            "--notification-body", body,
            "--notification-route", "scanResults"
        ]

        do {
            try process.run()
            process.waitUntilExit()
            if process.terminationStatus != 0 {
                fputs(
                    "Notification delivery failed with exit code \(process.terminationStatus).\n",
                    stderr
                )
            }
        } catch {
            fputs("Notification delivery failed: \(error.localizedDescription)\n", stderr)
        }
    }
}
