import ClamAVCore
import Foundation

enum SupportReportBuilder {
    static func scanReport(_ report: ScanReport) -> String {
        let findingLines = report.malwareFindings.map { finding in
            let status = finding.ignoredAt.map {
                " [Ignored \($0.formatted(date: .abbreviated, time: .standard)); file left in place]"
            } ?? " [Review required]"
            return "- \(finding.signature): \(finding.filePath)\(status)"
        }
        .joined(separator: "\n")

        return """
        ClamAV Studio Scan Report
        Target: \(report.target.path)
        Backend: \(report.backend.displayName)
        Profile: \(report.profile.displayName(for: report.backend))
        Started: \(report.startedAt.formatted(date: .abbreviated, time: .standard))
        Finished: \(report.endedAt.formatted(date: .abbreviated, time: .standard))
        Result: \(report.outcome.displayName)
        Exit Code: \(report.terminationStatus)
        Malware Findings: \(report.malwareFindings.count)
        Ignored Findings: \(report.ignoredMalwareFindings.count)
        Coverage Alerts: \(report.coverageFindings.count)
        Errors: \(report.summary.totalErrors ?? 0)
        Transcript Truncated: \(report.transcriptWasTruncated == true ? "Yes" : "No")

        Findings
        \(findingLines)

        Coverage Alerts
        \(report.coverageFindings.map { "- \($0.signature): \($0.filePath)" }.joined(separator: "\n"))

        Transcript
        \(report.transcript)
        """
    }

    // Diagnostics intentionally contain paths and command output, so they are
    // generated only when the user explicitly exports a local support file.
    @MainActor
    static func diagnostics(for model: AppModel) -> String {
        var lines: [String] = []

        func section(_ title: String) {
            lines.append("")
            lines.append(title)
            lines.append(String(repeating: "=", count: title.count))
        }

        func row(_ title: String, _ value: String?) {
            let cleaned = value?.trimmingCharacters(in: .whitespacesAndNewlines)
            lines.append("\(title): \(cleaned?.isEmpty == false ? cleaned! : "None")")
        }

        func path(_ url: URL?) -> String? {
            url?.path
        }

        func tail(_ text: String, maxLines: Int = 40) -> String {
            let output = text
                .components(separatedBy: .newlines)
                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                .filter { !$0.isEmpty }
                .suffix(maxLines)
                .joined(separator: "\n")
            return output.isEmpty ? "None" : output
        }

        let bundle = Bundle.main
        let version = bundle.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String
        let build = bundle.object(forInfoDictionaryKey: "CFBundleVersion") as? String

        lines.append("ClamAV Studio Diagnostics")
        lines.append("Generated: \(Date().formatted(date: .abbreviated, time: .standard))")

        section("App")
        row("Bundle identifier", bundle.bundleIdentifier)
        row("Version", version.map { version in
            build.map { "\(version) (\($0))" } ?? version
        })
        row("Work state", model.workState.statusText)
        row("Selected screen", model.selection?.title)

        section("Setup")
        row("Progress", model.setupProgress.label)
        for step in model.setupSteps {
            row(step.title, "\(step.state) - \(step.detail)")
        }

        section("Backends")
        row("Selected backend", model.selectedBackend.displayName)
        row("Selected profile", model.selectedProfile.displayName(for: model.selectedBackend))
        row("Recursive folder scans", model.recursiveScan ? "On" : "Off")
        row("Advanced options", model.advancedOptionsEnabled ? "On" : "Off")
        row("clamscan", path(model.installation.scanner))
        row("clamdscan", path(model.installation.daemonScanner))
        row("clamd", path(model.installation.daemon))
        row("freshclam", path(model.installation.updater))
        row("YARA", path(model.installation.yara))
        row("ClamAV version", model.installation.versionDescription)
        row("Daemon version", model.installation.daemonVersionDescription)
        row("YARA version", model.installation.yaraVersionDescription)

        section("Definitions")
        row("freshclam.conf", model.definitionReadiness.configurationState.displayName)
        row("freshclam.conf path", path(model.definitionReadiness.configurationPath))
        row("Database", model.definitionReadiness.databaseState.displayName)
        row("Database path", path(model.definitionReadiness.databaseDirectory))
        row("Freshness", model.definitionFreshness.displayName)
        row(
            "Last updated",
            model.definitionReadiness.latestUpdateAt?.formatted(date: .abbreviated, time: .standard)
        )
        row(
            "Signature files",
            model.definitionReadiness.signatureFiles.isEmpty
                ? nil
                : model.definitionReadiness.signatureFiles.joined(separator: ", ")
        )
        row(
            "Issues",
            model.definitionReadiness.issues.isEmpty
                ? nil
                : model.definitionReadiness.issues.joined(separator: "; ")
        )

        section("Daemon")
        row("Readiness", model.daemonReadiness.canScan ? "Ready" : "Needs setup")
        row("Status", model.daemonReadiness.statusMessage)
        row("Configuration", model.daemonReadiness.configurationState.displayName)
        row("Configuration path", path(model.daemonReadiness.configurationPath))
        row("Sample configuration", path(model.daemonReadiness.sampleConfigurationPath))
        row("Scan limits", model.daemonReadiness.scanLimits?.summary)
        row(
            "Diagnostic output",
            model.daemonReadiness.diagnosticOutput.trimmingCharacters(in: .whitespacesAndNewlines)
        )

        section("System")
        row("Load average", model.systemMetrics.loadAverage.formatted(.number.precision(.fractionLength(2))))
        row("Memory", "\(model.systemMetrics.physicalMemoryGB.formatted(.number.precision(.fractionLength(1)))) GB")
        row(
            "Disk free",
            "\(model.systemMetrics.diskFreeGB.formatted(.number.precision(.fractionLength(1)))) GB of \(model.systemMetrics.diskTotalGB.formatted(.number.precision(.fractionLength(1)))) GB"
        )
        row("Uptime", duration(model.systemMetrics.uptimeHours * 3600))

        section("Package Managers")
        if model.packageManagers.isEmpty {
            row("Detected", "None")
        } else {
            for manager in model.packageManagers {
                row(manager.kind.displayName, manager.versionDescription ?? manager.executable.path)
            }
        }

        section("Saved Overrides")
        row("Scanner override", model.scannerPath)
        row("Daemon scan override", model.daemonScannerPath)
        row("Daemon override", model.daemonPath)
        row("Updater override", model.updaterPath)
        row("Definitions override", model.databasePath)
        row("Daemon config override", model.clamdConfigPath)
        row("YARA app override", model.yaraExecutablePath)
        row("YARA rules", model.yaraRulesPath)

        section("Notifications")
        row("Permission", model.notificationPermission.displayName)
        row("Last delivery", model.notificationDeliveryStatus)

        section("Storage")
        row("Scan target", model.scanTarget?.path)
        row("Watched target", model.watchedURL?.path)
        row("Folder Watch", model.folderWatchStatus)
        row("Persistence", model.persistenceStatus)
        row("History reports", "\(model.reports.count)")
        row("Quarantine items", "\(model.quarantineItems.count)")
        row("Schedules", "\(model.schedules.count)")

        if let report = model.latestReport {
            section("Latest Scan")
            row("Target", report.target.path)
            row("Backend", report.backend.displayName)
            row("Profile", report.profile.displayName(for: report.backend))
            row("Started", report.startedAt.formatted(date: .abbreviated, time: .standard))
            row("Finished", report.endedAt.formatted(date: .abbreviated, time: .standard))
            row("Result", report.outcome.displayName)
            row("Exit code", "\(report.terminationStatus)")
            row("Malware findings", "\(report.malwareFindings.count)")
            row("Coverage alerts", "\(report.coverageFindings.count)")
            row("Scanned files", report.summary.scannedFiles.map(String.init))
            row("Data scanned", report.summary.dataScanned)
            row("Elapsed", report.summary.elapsedSeconds.map(duration))
            row("Errors", report.summary.totalErrors.map(String.init))
            row("Diagnostic", report.diagnosticMessage)
        }

        section("Recent Activity")
        if model.activity.isEmpty {
            row("Activity", "None")
        } else {
            for entry in model.activity.prefix(25) {
                lines.append(
                    "\(entry.date.formatted(date: .abbreviated, time: .standard)) [\(entry.level.rawValue)] \(entry.message)"
                )
            }
        }

        section("Recent Transcripts")
        row("Setup", tail(model.setupTranscript))
        row("Daemon setup", tail(model.daemonSetupTranscript))
        row("Engine preview", tail(model.enginePreviewTranscript))
        row("Engine update", tail(model.engineUpdateTranscript))

        return lines.joined(separator: "\n") + "\n"
    }

    private static func duration(_ interval: TimeInterval) -> String {
        if interval < 1 {
            return interval.formatted(.number.precision(.fractionLength(2))) + "s"
        }
        if interval < 60 {
            return interval.formatted(.number.precision(.fractionLength(1))) + "s"
        }

        let minutes = Int(interval) / 60
        let seconds = Int(interval) % 60
        return "\(minutes)m \(seconds)s"
    }
}
