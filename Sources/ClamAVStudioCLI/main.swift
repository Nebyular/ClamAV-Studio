import ClamAVCore
import Foundation
import IOKit.ps

/// Background scan helper run by per-schedule LaunchAgents.
///
/// It applies the same scope rules as the app (presets, default exclusions,
/// cloud-only skipping), uses the app's already-loaded engine when one is
/// running, and otherwise runs clamscan over an explicit file list.
@main
struct ClamAVStudioCLI {
    static func main() async {
        let arguments = Array(CommandLine.arguments.dropFirst())

        let preset = ScanPreset(rawValue: value(after: "--preset", in: arguments) ?? "custom") ?? .custom
        let target = value(after: "--target", in: arguments)
        if preset == .custom, target == nil {
            fputs("Missing --target\n", stderr)
            exit(64)
        }

        // Schedules set up by 0.2 can still name the daemon mode, and its tool.
        let knownBackend = ScanBackend(rawValue: value(after: "--backend", in: arguments) ?? "clamscan")
        let backend = knownBackend ?? .clamscan
        let recursive = value(after: "--recursive", in: arguments) != "false"
        let scannerPath = knownBackend == nil ? nil : value(after: "--scanner", in: arguments)
        let databasePath = value(after: "--database", in: arguments)
        let yaraRules = value(after: "--yara-rules", in: arguments)
        let scheduleID = value(after: "--schedule-id", in: arguments).flatMap(UUID.init(uuidString:))
        let notifyOnCompletion = value(after: "--notify-complete", in: arguments) != "false"
        let notifyOnMalware = value(after: "--notify-malware", in: arguments) != "false"
        let notifyOnFailure = value(after: "--notify-failure", in: arguments) != "false"
        let skipCloud = value(after: "--skip-cloud", in: arguments) != "false"
        let includeMedia = value(after: "--include-media", in: arguments) == "true"
        let pauseOnBattery = value(after: "--pause-on-battery", in: arguments) == "true"
        let sizeLimit = ScanSizeLimit(rawValue: value(after: "--size-limit", in: arguments) ?? "") ?? .standard
        let detectsUnwantedApps = value(after: "--unwanted-apps", in: arguments) == "true"
        let allowed = value(after: "--always-ignored", in: arguments)
            .map { AllowedFiles(contentsOf: URL(fileURLWithPath: $0)) } ?? AllowedFiles()
        let engineSocket = value(after: "--engine-socket", in: arguments)
        let userExclusions = values(after: "--exclude", in: arguments).map { ExclusionRule($0) }
        let outputDirectory = value(after: "--output-dir", in: arguments)
            .map(URL.init(fileURLWithPath:))
            ?? value(after: "--output", in: arguments)
                .map(URL.init(fileURLWithPath:))?
                .deletingLastPathComponent()
                .appendingPathComponent("Reports", isDirectory: true)
        let home = FileManager.default.homeDirectoryForCurrentUser
        let targetURL = target.map(URL.init(fileURLWithPath:)) ?? home
        let startedAt = Date()

        if pauseOnBattery, let reason = powerDeferralReason() {
            print("Background scan postponed: \(reason).")
            exit(0)
        }

        let service = ClamAVService()
        let installation = await service.detectInstallation(
            scannerOverride: backend == .clamscan || backend == .engine ? scannerPath.map(URL.init(fileURLWithPath:)) : nil,
            updaterOverride: value(after: "--updater", in: arguments).map(URL.init(fileURLWithPath:)),
            yaraOverride: backend == .yara ? scannerPath.map(URL.init(fileURLWithPath:)) : nil,
            databaseOverride: databasePath.map(URL.init(fileURLWithPath:))
        )

        if let freshclamDirectory = value(after: "--freshclam-dir", in: arguments) {
            await updateDefinitionsIfDue(
                service: service,
                installation: installation,
                directory: URL(fileURLWithPath: freshclamDirectory),
                engineSocket: engineSocket
            )
        }

        do {
            var report: ScanReport
            switch backend {
            case .yara:
                guard let scanner = installation.yara else { throw ClamAVError.scannerUnavailable }
                guard let yaraRules else { throw ClamAVError.commandFailed("Missing --yara-rules") }
                let ruleFiles = try await service.validateYaraRules(source: URL(fileURLWithPath: yaraRules), executable: scanner)
                report = try await service.scanYara(
                    target: targetURL,
                    options: YaraScanOptions(ruleFiles: ruleFiles, recursive: recursive),
                    executable: scanner
                ) { _ in }

            case .clamscan, .engine:
                let scope = makeScope(
                    preset: preset,
                    target: targetURL,
                    recursive: recursive,
                    home: home,
                    database: installation.signatureDatabase,
                    skipCloud: skipCloud,
                    includeMedia: includeMedia,
                    userExclusions: userExclusions
                )
                let workers = max(ProcessInfo.processInfo.activeProcessorCount / 2, 1)
                let runner = ScanRunner(enumerator: FileEnumerator(home: home.path))
                if let engineSocket, ClamdClient(socketPath: engineSocket).ping() {
                    report = await runner.run(
                        scope: scope,
                        engine: .socket(path: engineSocket, workers: workers),
                        preset: preset,
                        recorder: ScanProgressRecorder(),
                        priority: .background
                    )
                } else {
                    guard let scanner = installation.scanner else { throw ClamAVError.scannerUnavailable }
                    report = await runner.run(
                        scope: scope,
                        engine: .clamscan(executable: scanner, databasePath: installation.signatureDatabase, sizeLimit: sizeLimit, detectsUnwantedApps: detectsUnwantedApps),
                        preset: preset,
                        recorder: ScanProgressRecorder(),
                        priority: .background
                    )
                }
            }

            report = allowed.apply(to: report)
            report.source = "Background schedule"
            report.warnsAboutLargeFiles = value(after: "--warn-large-files", in: arguments) == "true"
            report.scheduleID = scheduleID
            if report.preset == nil { report.preset = preset }

            if let outputDirectory {
                try ScanReportStore(directory: outputDirectory).save(report)
            }
            print("\(report.displayTitle): \(report.outcome.displayName) — \(report.resultSummaryText)")

            let shouldNotify: Bool
            switch report.outcome {
            case .noThreatsFound:
                shouldNotify = notifyOnCompletion
            case .threatsFound:
                shouldNotify = notifyOnMalware
            case .incomplete, .failed:
                shouldNotify = notifyOnFailure
            case .cancelled:
                shouldNotify = false
            }
            if shouldNotify {
                sendNotification(for: report)
            }
            exit(report.completedSuccessfully ? 0 : 2)
        } catch {
            // Persist background failures too, so History does not stay silent.
            let report = ScanReport(
                target: targetURL,
                backend: backend,
                startedAt: startedAt,
                endedAt: Date(),
                terminationStatus: 2,
                findings: [],
                summary: ScanSummary(totalErrors: 1),
                transcript: error.localizedDescription,
                source: "Background schedule",
                scheduleID: scheduleID,
                preset: preset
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

    /// Once a day at most, shared with the app. A failed update never stops the
    /// scan: older definitions still find most things.
    private static func updateDefinitionsIfDue(
        service: ClamAVService,
        installation: ClamAVInstallation,
        directory: URL,
        engineSocket: String?
    ) async {
        let stamp = DefinitionCheckStamp(directory: directory)
        guard let updater = installation.updater, stamp.isDue() else { return }
        stamp.record()
        do {
            let report = try await service.updateDefinitions(
                updater: updater,
                database: installation.signatureDatabase,
                generatedConfigDirectory: directory
            )
            guard report.completedSuccessfully else {
                fputs("Couldn't update definitions: \(report.diagnosticMessage)\n", stderr)
                return
            }
            print("Definitions updated.")
            if let engineSocket {
                _ = try? ClamdClient(socketPath: engineSocket).reload()
            }
        } catch {
            fputs("Couldn't update definitions: \(error.localizedDescription)\n", stderr)
        }
    }

    private static func makeScope(
        preset: ScanPreset,
        target: URL,
        recursive: Bool,
        home: URL,
        database: URL?,
        skipCloud: Bool,
        includeMedia: Bool,
        userExclusions: [ExclusionRule]
    ) -> ScanScope {
        let targets: [ScanTargetSpec]
        switch preset {
        case .quick:
            targets = ScanScope.quickScanTargets(home: home, temporaryDirectory: URL(fileURLWithPath: NSTemporaryDirectory()))
        case .full:
            targets = ScanScope.fullScanTargets(home: home)
        case .custom:
            targets = [ScanTargetSpec(target)]
        }
        let support = home.appendingPathComponent("Library/Application Support/ClamAV Studio")
        var exclusions = ScanScope.defaultExclusions(appSupportDirectory: support, databaseDirectory: database)
        if !includeMedia {
            exclusions += ScanScope.mediaLibraryExclusions
        }
        exclusions += userExclusions
        if preset == .custom {
            exclusions.removeAll { $0.matches(path: target.path, name: target.lastPathComponent, home: home.path) }
        }
        return ScanScope(
            targets: targets,
            recursive: recursive,
            exclusions: exclusions,
            stayOnTargetVolume: true,
            skipCloudOnlyFiles: skipCloud
        )
    }

    private static func powerDeferralReason() -> String? {
        if ProcessInfo.processInfo.isLowPowerModeEnabled {
            return "Low Power Mode is on"
        }
        let thermal = ProcessInfo.processInfo.thermalState
        if thermal == .serious || thermal == .critical {
            return "the Mac is running hot"
        }
        guard let info = IOPSCopyPowerSourcesInfo()?.takeRetainedValue(),
              let list = IOPSCopyPowerSourcesList(info)?.takeRetainedValue() as? [CFTypeRef] else {
            return nil
        }
        for source in list {
            guard let description = IOPSGetPowerSourceDescription(info, source)?.takeUnretainedValue() as? [String: Any],
                  description[kIOPSPowerSourceStateKey] as? String == kIOPSBatteryPowerValue,
                  let current = description[kIOPSCurrentCapacityKey] as? Int,
                  let maximum = description[kIOPSMaxCapacityKey] as? Int,
                  maximum > 0,
                  Double(current) / Double(maximum) < 0.2 else { continue }
            return "the battery is below 20%"
        }
        return nil
    }

    private static func value(after flag: String, in arguments: [String]) -> String? {
        guard let index = arguments.firstIndex(of: flag) else { return nil }
        let valueIndex = arguments.index(after: index)
        guard valueIndex < arguments.endIndex else { return nil }
        return arguments[valueIndex]
    }

    private static func values(after flag: String, in arguments: [String]) -> [String] {
        var result: [String] = []
        var index = arguments.startIndex
        while index < arguments.endIndex {
            if arguments[index] == flag, arguments.index(after: index) < arguments.endIndex {
                result.append(arguments[arguments.index(after: index)])
                index = arguments.index(index, offsetBy: 2)
            } else {
                index = arguments.index(after: index)
            }
        }
        return result
    }

    private static func sendNotification(for report: ScanReport) {
        let title: String
        switch report.outcome {
        case .noThreatsFound:
            title = "No threats found"
        case .threatsFound:
            title = "Threat found"
        case .incomplete:
            title = "Some files weren't checked"
        case .failed:
            title = "The scheduled scan couldn't run"
        case .cancelled:
            title = "The scheduled scan was stopped"
        }

        let body = "\(report.displayTitle): \(report.resultSummaryText)."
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
                fputs("Notification delivery failed with exit code \(process.terminationStatus).\n", stderr)
            }
        } catch {
            fputs("Notification delivery failed: \(error.localizedDescription)\n", stderr)
        }
    }
}
