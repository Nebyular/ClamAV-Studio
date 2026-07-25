import ClamAVCore
import Foundation

private func expect(_ condition: @autoclosure () -> Bool, _ message: String) {
    guard condition() else {
        fputs("Check failed: \(message)\n", stderr)
        exit(1)
    }
}

private final class RecordingRunner: CommandRunning, @unchecked Sendable {
    private(set) var executable: URL?
    private(set) var arguments: [String] = []
    private(set) var invocations: [(executable: URL, arguments: [String])] = []
    private var results: [CommandResult]

    init(results: [CommandResult] = []) {
        self.results = results
    }

    func run(executable: URL, arguments: [String]) async throws -> CommandResult {
        self.executable = executable
        self.arguments = arguments
        invocations.append((executable, arguments))

        if !results.isEmpty {
            return results.removeFirst()
        }

        return CommandResult(
            terminationStatus: 0,
            standardOutput: "updated",
            standardError: ""
        )
    }

    func runStreaming(
        executable: URL,
        arguments: [String],
        outputHandler: @escaping @Sendable (CommandOutputLine) -> Void
    ) async throws -> CommandResult {
        let result = try await run(executable: executable, arguments: arguments)
        for line in result.standardOutput.components(separatedBy: .newlines) where !line.isEmpty {
            outputHandler(CommandOutputLine(channel: .standardOutput, text: line))
        }
        for line in result.standardError.components(separatedBy: .newlines) where !line.isEmpty {
            outputHandler(CommandOutputLine(channel: .standardError, text: line))
        }
        return result
    }
}

private func checkCleanSummaryParsing() {
    let transcript = """

    ----------- SCAN SUMMARY -----------
    Known viruses: 8709334
    Scanned directories: 3
    Scanned files: 12
    Infected files: 0
    Total errors: 0
    Data scanned: 2.14 MB
    Data read: 1.82 MB (ratio 1.18:1)
    Time: 0.354 sec (0 m 0 s)
    """

    let parsed = ClamAVService.parseClamscanTranscript(transcript)

    expect(parsed.findings.isEmpty, "clean scan should not include findings")
    expect(parsed.summary.knownViruses == 8_709_334, "known virus count")
    expect(parsed.summary.scannedDirectories == 3, "directory count")
    expect(parsed.summary.scannedFiles == 12, "file count")
    expect(parsed.summary.infectedFiles == 0, "infected file count")
    expect(parsed.summary.totalErrors == 0, "error count")
    expect(parsed.summary.dataScanned == "2.14 MB", "data scanned")
    expect(parsed.summary.elapsedSeconds == 0.354, "elapsed seconds")
}

private func checkFindingParsingWithColons() {
    let transcript = """
    /Users/example/Samples/archive:2026/eicar.com: Win.Test.EICAR_HDB-1 FOUND

    ----------- SCAN SUMMARY -----------
    Scanned files: 1
    Infected files: 1
    Time: 0.008 sec (0 m 0 s)
    """

    let parsed = ClamAVService.parseClamscanTranscript(transcript)

    expect(parsed.findings.count == 1, "finding count")
    expect(parsed.findings[0].filePath == "/Users/example/Samples/archive:2026/eicar.com", "path with colon")
    expect(parsed.findings[0].signature == "Win.Test.EICAR_HDB-1", "signature")
    expect(parsed.summary.scannedFiles == 1, "scanned files")
    expect(parsed.summary.infectedFiles == 1, "infected files")
}

private func checkArgumentBuilder() {
    let options = ScanOptions(
        profile: .balanced,
        recursive: true,
        databasePath: URL(fileURLWithPath: "/opt/homebrew/var/lib/clamav")
    )

    let arguments = options.clamscanArguments(target: URL(fileURLWithPath: "/Users/example/Downloads"))

    expect(arguments.contains("--stdout"), "stdout argument")
    expect(arguments.contains("--infected"), "infected-only output")
    expect(arguments.contains("--bell=no"), "no bell")
    expect(arguments.contains("--alert-exceeds-max=yes"), "scan-limit alerts")
    expect(arguments.contains("--recursive=yes"), "recursive argument")
    expect(arguments.contains("--database=/opt/homebrew/var/lib/clamav"), "database argument")
    expect(arguments.last == "/Users/example/Downloads", "target is final argument")
}

private func checkStreamingArgumentBuilder() {
    let options = ScanOptions(profile: .deep, recursive: true, streamCleanFiles: true)
    let arguments = options.arguments(target: URL(fileURLWithPath: "/tmp/sample"), backend: .clamscan)

    expect(arguments.contains("--verbose"), "streaming scans should request verbose output")
    expect(!arguments.contains("--infected"), "streaming scans should not suppress clean file lines")
}

private func checkDaemonScanArguments() {
    let options = ScanOptions(
        profile: .multiscan,
        recursive: true,
        clamdConfigPath: URL(fileURLWithPath: "/opt/homebrew/etc/clamav/clamd.conf")
    )
    let arguments = options.arguments(target: URL(fileURLWithPath: "/tmp/sample"), backend: .clamdscan)

    expect(arguments.contains("--stdout"), "clamdscan stdout")
    expect(arguments.contains("--fdpass"), "clamdscan fdpass")
    expect(arguments.contains("--config-file=/opt/homebrew/etc/clamav/clamd.conf"), "clamdscan config")
    expect(arguments.contains("--infected"), "clamdscan infected-only default")
    expect(arguments.contains("--multiscan"), "clamdscan multiscan")
    expect(!arguments.contains(where: { $0.hasPrefix("--max-filesize") }), "clamdscan file limit comes from clamd.conf")
    expect(!arguments.contains(where: { $0.hasPrefix("--max-scansize") }), "clamdscan scan limit comes from clamd.conf")
    expect(!arguments.contains(where: { $0.hasPrefix("--max-recursion") }), "clamdscan recursion limit comes from clamd.conf")
    expect(arguments.last == "/tmp/sample", "clamdscan target is final argument")

    let streamingOptions = ScanOptions(
        profile: .balanced,
        recursive: true,
        clamdConfigPath: URL(fileURLWithPath: "/opt/homebrew/etc/clamav/clamd.conf"),
        streamCleanFiles: true
    )
    let streamingArguments = streamingOptions.arguments(target: URL(fileURLWithPath: "/tmp/sample"), backend: .clamdscan)
    expect(streamingArguments.contains("--verbose"), "clamdscan streaming scans should request verbose output")
    expect(!streamingArguments.contains("--infected"), "clamdscan streaming scans should not suppress clean file lines")
}

private func checkScannedFileParsing() {
    expect(ClamAVService.parseScannedFile(from: "/tmp/clean.txt: OK") == "/tmp/clean.txt", "OK file parsing")
    expect(ClamAVService.parseScannedFile(from: "/tmp/empty.txt: Empty file") == "/tmp/empty.txt", "empty file parsing")
}

private func checkYaraParsing() {
    let transcript = """
    SuspiciousRule [author="lab"] /tmp/sample.bin
    PlainRule /tmp/other.bin
    warning: rule is slow
    """

    let findings = ClamAVService.parseYaraTranscript(transcript)

    expect(findings.count == 2, "YARA finding count")
    expect(findings[0].signature == "YARA: SuspiciousRule", "YARA signature with metadata")
    expect(findings[0].filePath == "/tmp/sample.bin", "YARA metadata path")
    expect(findings[1].signature == "YARA: PlainRule", "YARA plain signature")
    expect(findings[1].filePath == "/tmp/other.bin", "YARA plain path")
}

private func checkYaraArguments() {
    let options = YaraScanOptions(
        ruleFiles: [
            URL(fileURLWithPath: "/rules/one.yar"),
            URL(fileURLWithPath: "/rules/two.yara")
        ],
        recursive: true
    )
    let arguments = options.arguments(target: URL(fileURLWithPath: "/samples"))

    expect(
        arguments == ["-r", "-m", "/rules/one.yar", "/rules/two.yara", "/samples"],
        "YARA arguments include each validated rule file"
    )
}

private func checkDefinitionFreshness() {
    let now = Date(timeIntervalSince1970: 2_000_000_000)

    func readiness(updated daysAgo: Double?) -> DefinitionReadiness {
        DefinitionReadiness(
            configurationState: .ready,
            databaseState: .ready,
            latestUpdateAt: daysAgo.map { now.addingTimeInterval(-$0 * 24 * 60 * 60) }
        )
    }

    expect(readiness(updated: 1).freshness(at: now) == .current, "one-day-old definitions are current")
    expect(readiness(updated: 4).freshness(at: now) == .aging, "four-day-old definitions are aging")
    expect(readiness(updated: 8).freshness(at: now) == .stale, "eight-day-old definitions are stale")
    expect(readiness(updated: nil).freshness(at: now) == .unknown, "missing update date is unknown")

    let unavailable = DefinitionReadiness(
        configurationState: .ready,
        databaseState: .empty,
        latestUpdateAt: now
    )
    expect(unavailable.freshness(at: now) == .unavailable, "an empty database is unavailable")
}

private func report(
    backend: ScanBackend = .clamscan,
    status: Int32 = 0,
    findings: [ThreatFinding] = [],
    summary: ScanSummary = ScanSummary(),
    endedAt: Date = Date(),
    transcript: String = ""
) -> ScanReport {
    ScanReport(
        target: URL(fileURLWithPath: "/tmp/sample"),
        profile: .balanced,
        backend: backend,
        startedAt: endedAt.addingTimeInterval(-1),
        endedAt: endedAt,
        terminationStatus: status,
        findings: findings,
        summary: summary,
        transcript: transcript
    )
}

private func checkOutcomeSemantics() {
    expect(report().outcome == .noThreatsFound, "successful empty scan is clean")

    let malware = ThreatFinding(
        filePath: "/tmp/eicar.com",
        signature: "Eicar-Test-Signature",
        rawLine: "/tmp/eicar.com: Eicar-Test-Signature FOUND"
    )
    expect(report(status: 1, findings: [malware]).outcome == .threatsFound, "malware produces a threat outcome")

    var ignoredMalware = malware
    ignoredMalware.ignoredAt = Date(timeIntervalSince1970: 2_000_000_000)
    let ignoredReport = report(status: 1, findings: [ignoredMalware])
    expect(ignoredReport.outcome == .threatsFound, "ignored malware remains an honest threat outcome")
    expect(ignoredReport.ignoredMalwareFindings == [ignoredMalware], "ignored finding is classified")
    expect(ignoredReport.unreviewedMalwareFindings.isEmpty, "ignored finding no longer needs review")

    let coverage = ThreatFinding(
        filePath: "/tmp/large.iso",
        signature: "Heuristics.Limits.Exceeded.MaxFileSize",
        rawLine: "/tmp/large.iso: Heuristics.Limits.Exceeded.MaxFileSize FOUND"
    )
    let limited = report(
        status: 1,
        findings: [coverage],
        summary: ScanSummary(infectedFiles: 1)
    )
    expect(!limited.foundThreats, "scan-limit alerts are not malware")
    expect(limited.coverageFindings == [coverage], "scan-limit alert is retained as a coverage issue")
    expect(limited.outcome == .incomplete, "scan-limit alert makes coverage incomplete")

    let parsed = ClamAVService.parseClamscanTranscript(coverage.rawLine)
    expect(parsed.findings.first?.effectiveKind == .scanLimit, "parsed limit warning is classified")

    expect(
        report(backend: .yara, status: 1).outcome == .failed,
        "YARA exit code 1 is a failure rather than a detection"
    )
    expect(
        report(summary: ScanSummary(totalErrors: 1)).outcome == .incomplete,
        "completed scan with errors is incomplete"
    )
}

private func checkEngineUpdatePlanCommands() {
    let packageManager = PackageManagerInstallation(
        kind: .homebrew,
        executable: URL(fileURLWithPath: "/opt/homebrew/bin/brew")
    )
    let plan = EngineUpdatePlan(
        packageManager: packageManager,
        previewArguments: ["outdated", "clamav"],
        updateArguments: ["upgrade", "clamav"]
    )

    expect(plan.previewCommand == "/opt/homebrew/bin/brew outdated clamav", "engine preview command")
    expect(plan.updateCommand == "/opt/homebrew/bin/brew upgrade clamav", "engine update command")
}

private func checkInstallCommand() async throws {
    let packageManager = PackageManagerInstallation(
        kind: .homebrew,
        executable: URL(fileURLWithPath: "/opt/homebrew/bin/brew")
    )
    let runner = RecordingRunner()
    let service = ClamAVService(runner: runner)

    _ = try await service.installClamAV(packageManager: packageManager) { _ in }

    expect(runner.executable == packageManager.executable, "install executable")
    expect(runner.arguments == ["install", "clamav"], "install arguments")
}

private func checkDefinitionReadiness() throws {
    let root = FileManager.default.temporaryDirectory
        .appendingPathComponent("clamav-core-checks-\(UUID().uuidString)", isDirectory: true)
    let bin = root.appendingPathComponent("bin", isDirectory: true)
    let etc = root
        .appendingPathComponent("etc", isDirectory: true)
        .appendingPathComponent("clamav", isDirectory: true)
    let database = root
        .appendingPathComponent("var", isDirectory: true)
        .appendingPathComponent("lib", isDirectory: true)
        .appendingPathComponent("clamav", isDirectory: true)

    try FileManager.default.createDirectory(at: bin, withIntermediateDirectories: true)
    try FileManager.default.createDirectory(at: etc, withIntermediateDirectories: true)
    try FileManager.default.createDirectory(at: database, withIntermediateDirectories: true)

    let freshclam = bin.appendingPathComponent("freshclam")
    try "#!/bin/sh\nexit 0\n".write(to: freshclam, atomically: true, encoding: .utf8)
    try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: freshclam.path)

    try "Example\nDatabaseMirror database.clamav.net\n".write(
        to: etc.appendingPathComponent("freshclam.conf.sample"),
        atomically: true,
        encoding: .utf8
    )

    let service = ClamAVService()
    var readiness = service.definitionReadiness(updater: freshclam, database: database)
    expect(readiness.configurationState == .sampleOnly, "sample-only freshclam config")
    expect(readiness.databaseState == .empty, "empty database state")
    expect(readiness.canScanWithClamAV == false, "empty database cannot scan")

    try "fake signatures\n".write(
        to: database.appendingPathComponent("daily.cvd"),
        atomically: true,
        encoding: .utf8
    )

    readiness = service.definitionReadiness(updater: freshclam, database: database)
    expect(readiness.databaseState == .ready, "ready database state")
    expect(readiness.signatureFiles == ["daily.cvd"], "signature file list")

    try? FileManager.default.removeItem(at: root)
}

private func checkGeneratedFreshclamUpdateArguments() async throws {
    let root = FileManager.default.temporaryDirectory
        .appendingPathComponent("clamav-update-checks-\(UUID().uuidString)", isDirectory: true)
    let bin = root.appendingPathComponent("bin", isDirectory: true)
    let etc = root
        .appendingPathComponent("etc", isDirectory: true)
        .appendingPathComponent("clamav", isDirectory: true)
    let database = root
        .appendingPathComponent("var", isDirectory: true)
        .appendingPathComponent("lib", isDirectory: true)
        .appendingPathComponent("clamav", isDirectory: true)
    let generated = root.appendingPathComponent("generated", isDirectory: true)

    try FileManager.default.createDirectory(at: bin, withIntermediateDirectories: true)
    try FileManager.default.createDirectory(at: etc, withIntermediateDirectories: true)
    try FileManager.default.createDirectory(at: database, withIntermediateDirectories: true)

    let freshclam = bin.appendingPathComponent("freshclam")
    try "#!/bin/sh\nexit 0\n".write(to: freshclam, atomically: true, encoding: .utf8)
    try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: freshclam.path)
    try "Example\n".write(
        to: etc.appendingPathComponent("freshclam.conf"),
        atomically: true,
        encoding: .utf8
    )

    let runner = RecordingRunner()
    let service = ClamAVService(runner: runner)
    let report = try await service.updateDefinitions(
        updater: freshclam,
        database: database,
        generatedConfigDirectory: generated
    )

    expect(report.completedSuccessfully, "generated config update succeeds")
    expect(report.usedGeneratedConfiguration, "generated config was used")
    expect(runner.arguments.contains("--stdout"), "freshclam stdout argument")
    expect(runner.arguments.contains("--show-progress"), "freshclam progress argument")
    expect(runner.arguments.contains("--datadir=\(database.path)"), "freshclam datadir argument")
    expect(runner.arguments.contains("--config-file=\(generated.appendingPathComponent("freshclam.conf").path)"), "freshclam generated config argument")

    let generatedConfig = try String(contentsOf: generated.appendingPathComponent("freshclam.conf"), encoding: .utf8)
    expect(generatedConfig.contains("DatabaseMirror database.clamav.net"), "generated config mirror")

    try? FileManager.default.removeItem(at: root)
}

private func checkDaemonReadiness() async throws {
    let root = FileManager.default.temporaryDirectory
        .appendingPathComponent("clamav-daemon-checks-\(UUID().uuidString)", isDirectory: true)
    let bin = root.appendingPathComponent("bin", isDirectory: true)
    let etc = root
        .appendingPathComponent("etc", isDirectory: true)
        .appendingPathComponent("clamav", isDirectory: true)

    try FileManager.default.createDirectory(at: bin, withIntermediateDirectories: true)
    try FileManager.default.createDirectory(at: etc, withIntermediateDirectories: true)

    let clamdscan = bin.appendingPathComponent("clamdscan")
    try "#!/bin/sh\nexit 0\n".write(to: clamdscan, atomically: true, encoding: .utf8)
    try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: clamdscan.path)

    let sampleConfig = etc.appendingPathComponent("clamd.conf.sample")
    try "Example\nLocalSocket /tmp/clamd.sock\n".write(to: sampleConfig, atomically: true, encoding: .utf8)

    let runner = RecordingRunner()
    let service = ClamAVService(runner: runner)
    var readiness = await service.daemonReadiness(
        daemonScanner: clamdscan,
        daemon: nil,
        configOverride: nil
    )
    expect(readiness.configurationState == .sampleOnly, "sample-only daemon config")
    expect(readiness.canScan == false, "sample-only daemon cannot scan")

    let config = etc.appendingPathComponent("clamd.conf")
    try """
    LocalSocket /tmp/clamd.sock
    MaxFileSize 125M
    MaxScanSize 600M
    MaxRecursion 18
    AlertExceedsMax yes

    """.write(to: config, atomically: true, encoding: .utf8)

    readiness = await service.daemonReadiness(
        daemonScanner: clamdscan,
        daemon: nil,
        configOverride: nil
    )
    expect(readiness.configurationState == .ready, "daemon config ready")
    expect(readiness.canScan, "daemon readiness scan succeeds")
    expect(runner.arguments.contains("--stdout"), "daemon probe stdout")
    expect(runner.arguments.contains("--fdpass"), "daemon probe fdpass")
    expect(runner.arguments.contains("--config-file=\(config.path)"), "daemon probe config")
    expect(readiness.scanLimits?.maxFileSize == "125M", "daemon file-size limit")
    expect(readiness.scanLimits?.maxScanSize == "600M", "daemon scan-size limit")
    expect(readiness.scanLimits?.maxRecursion == "18", "daemon recursion limit")
    expect(readiness.scanLimits?.alertsWhenLimitsAreExceeded == true, "daemon limit alerts")

    try? FileManager.default.removeItem(at: root)
}

private func checkGeneratedDaemonConfiguration() throws {
    let root = FileManager.default.temporaryDirectory
        .appendingPathComponent("clamav-daemon-config-\(UUID().uuidString)", isDirectory: true)
    let bin = root.appendingPathComponent("bin", isDirectory: true)
    let etc = root
        .appendingPathComponent("etc", isDirectory: true)
        .appendingPathComponent("clamav", isDirectory: true)
    let certs = etc.appendingPathComponent("certs", isDirectory: true)
    let database = root
        .appendingPathComponent("var", isDirectory: true)
        .appendingPathComponent("lib", isDirectory: true)
        .appendingPathComponent("clamav", isDirectory: true)

    try FileManager.default.createDirectory(at: bin, withIntermediateDirectories: true)
    try FileManager.default.createDirectory(at: etc, withIntermediateDirectories: true)
    try FileManager.default.createDirectory(at: certs, withIntermediateDirectories: true)
    try FileManager.default.createDirectory(at: database, withIntermediateDirectories: true)

    let clamdscan = bin.appendingPathComponent("clamdscan")
    try "#!/bin/sh\nexit 0\n".write(to: clamdscan, atomically: true, encoding: .utf8)
    try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: clamdscan.path)

    try "Example\n".write(
        to: etc.appendingPathComponent("clamd.conf.sample"),
        atomically: true,
        encoding: .utf8
    )

    let service = ClamAVService()
    let report = try service.configureDaemon(
        daemonScanner: clamdscan,
        daemon: nil,
        database: database,
        configOverride: nil
    )

    expect(report.wroteConfiguration, "daemon config was generated")
    expect(report.configurationPath == etc.appendingPathComponent("clamd.conf"), "daemon config path")
    expect(report.databaseDirectory == database, "daemon database path")
    expect(report.socketPath.lastPathComponent == "clamav-studio-clamd.sock", "daemon socket path")

    let contents = try String(contentsOf: report.configurationPath, encoding: .utf8)
    expect(!contents.contains("\nExample\n"), "generated daemon config removes Example")
    expect(contents.contains("DatabaseDirectory \(database.path)"), "generated daemon config database")
    expect(contents.contains("CVDCertsDirectory \(certs.path)"), "generated daemon config certs")
    expect(contents.contains("LocalSocket \(report.socketPath.path)"), "generated daemon config socket")
    expect(contents.contains("AlertExceedsMax yes"), "generated daemon config reports skipped oversized content")

    try? FileManager.default.removeItem(at: root)
}

private func checkRestartDaemonService() async throws {
    let packageManager = PackageManagerInstallation(
        kind: .homebrew,
        executable: URL(fileURLWithPath: "/opt/homebrew/bin/brew")
    )
    let runner = RecordingRunner()
    let service = ClamAVService(runner: runner)

    _ = try await service.restartDaemonService(packageManager: packageManager) { _ in }

    expect(runner.executable == packageManager.executable, "daemon service executable")
    expect(runner.arguments == ["services", "restart", "clamav"], "daemon service arguments")
}

private func checkYaraResolutionAndValidation() async throws {
    let root = FileManager.default.temporaryDirectory
        .appendingPathComponent("clamav-yara-checks-\(UUID().uuidString)", isDirectory: true)
    let nested = root.appendingPathComponent("nested", isDirectory: true)
    try FileManager.default.createDirectory(at: nested, withIntermediateDirectories: true)

    let firstRule = root.appendingPathComponent("first.yar")
    let secondRule = nested.appendingPathComponent("second.yara")
    try "rule First { condition: true }\n".write(to: firstRule, atomically: true, encoding: .utf8)
    try "rule Second { condition: true }\n".write(to: secondRule, atomically: true, encoding: .utf8)
    try "not a rule\n".write(
        to: nested.appendingPathComponent("ignore.txt"),
        atomically: true,
        encoding: .utf8
    )

    let executable = root.appendingPathComponent("yara")
    try "#!/bin/sh\nexit 0\n".write(to: executable, atomically: true, encoding: .utf8)
    try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: executable.path)

    let runner = RecordingRunner()
    let service = ClamAVService(runner: runner)
    let resolved = try service.resolveYaraRuleFiles(source: root)
    let expectedRules = [firstRule, secondRule].sorted {
        $0.path.localizedStandardCompare($1.path) == .orderedAscending
    }
    expect(
        resolved.map(\.standardizedFileURL.path) == expectedRules.map(\.standardizedFileURL.path),
        "YARA rules are resolved recursively and sorted"
    )

    let validated = try await service.validateYaraRules(source: root, executable: executable)
    expect(validated == resolved, "validated YARA rules are returned")
    expect(runner.arguments.dropLast() == resolved.map(\.path)[...], "YARA validator receives each rule")
    expect(runner.arguments.last?.hasSuffix(".empty") == true, "YARA validator uses an empty probe")

    let invalidRunner = RecordingRunner(results: [
        CommandResult(
            terminationStatus: 1,
            standardOutput: "",
            standardError: "error: syntax error"
        )
    ])
    let invalidService = ClamAVService(runner: invalidRunner)
    do {
        _ = try await invalidService.validateYaraRules(source: firstRule, executable: executable)
        expect(false, "invalid YARA rules should fail validation")
    } catch {
        expect(
            error.localizedDescription.localizedCaseInsensitiveContains("syntax error"),
            "YARA validation error explains the parser failure"
        )
    }

    try? FileManager.default.removeItem(at: root)
}

private func checkYaraExitOneIsFailure() async throws {
    let root = FileManager.default.temporaryDirectory
        .appendingPathComponent("clamav-yara-exit-check-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
    let executable = root.appendingPathComponent("yara")
    let rule = root.appendingPathComponent("rule.yar")
    let target = root.appendingPathComponent("target.bin")
    try "#!/bin/sh\nexit 0\n".write(to: executable, atomically: true, encoding: .utf8)
    try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: executable.path)
    try "rule Sample { condition: true }\n".write(to: rule, atomically: true, encoding: .utf8)
    try Data().write(to: target)

    let runner = RecordingRunner(results: [
        CommandResult(
            terminationStatus: 1,
            standardOutput: "",
            standardError: "could not scan target"
        )
    ])
    let service = ClamAVService(runner: runner)
    let scan = try await service.scanYara(
        target: target,
        options: YaraScanOptions(ruleFiles: [rule]),
        executable: executable
    ) { _ in }

    expect(scan.findings.isEmpty, "YARA error output is not parsed as malware")
    expect(!scan.foundThreats, "YARA exit code 1 is not a threat")
    expect(scan.outcome == .failed, "YARA exit code 1 reports failure")

    try? FileManager.default.removeItem(at: root)
}

private func checkScanReportStore() throws {
    let root = FileManager.default.temporaryDirectory
        .appendingPathComponent("clamav-report-store-\(UUID().uuidString)", isDirectory: true)
    let reportsDirectory = root.appendingPathComponent("Reports", isDirectory: true)
    let store = ScanReportStore(directory: reportsDirectory, maximumReportCount: 2)
    let baseDate = Date(timeIntervalSince1970: 2_000_000_000)

    let oldest = report(
        endedAt: baseDate,
        transcript: String(repeating: "a", count: 70_000)
    )
    let ignoredAt = baseDate.addingTimeInterval(-30)
    let ignoredFinding = ThreatFinding(
        filePath: "/tmp/ignored-eicar.com",
        signature: "Eicar-Test-Signature",
        rawLine: "/tmp/ignored-eicar.com: Eicar-Test-Signature FOUND",
        ignoredAt: ignoredAt
    )
    let middle = report(
        status: 1,
        findings: [ignoredFinding],
        endedAt: baseDate.addingTimeInterval(1)
    )
    let newest = report(endedAt: baseDate.addingTimeInterval(2))
    try store.save(oldest)
    try store.save(middle)
    try store.save(newest)

    let loaded = try store.load()
    expect(loaded.warnings.isEmpty, "valid report files load without warnings")
    expect(loaded.reports.map(\.id) == [newest.id, middle.id], "report store retains newest reports")
    expect(
        loaded.reports.last?.ignoredMalwareFindings.first?.ignoredAt == ignoredAt,
        "ignored finding state survives report persistence"
    )
    expect(
        !FileManager.default.fileExists(
            atPath: reportsDirectory.appendingPathComponent("\(oldest.id.uuidString.lowercased()).json").path
        ),
        "old report file is removed when the limit is exceeded"
    )

    let newestURL = reportsDirectory.appendingPathComponent("\(newest.id.uuidString.lowercased()).json")
    let reportPermissions = try FileManager.default.attributesOfItem(atPath: newestURL.path)[.posixPermissions] as? NSNumber
    let directoryPermissions = try FileManager.default.attributesOfItem(atPath: reportsDirectory.path)[.posixPermissions] as? NSNumber
    expect((reportPermissions?.intValue ?? 0) & 0o777 == 0o600, "report files are private")
    expect((directoryPermissions?.intValue ?? 0) & 0o777 == 0o700, "report directory is private")

    let persisted = oldest.persisted()
    expect(persisted.transcript.count == 65_536, "persisted transcript is bounded")
    expect(persisted.transcriptWasTruncated == true, "persisted report records truncation")

    let migrationDirectory = root.appendingPathComponent("MigratedReports", isDirectory: true)
    let migrationStore = ScanReportStore(directory: migrationDirectory, maximumReportCount: 2)
    let legacyURL = root.appendingPathComponent("scan-history.json")
    let encoder = JSONEncoder()
    encoder.dateEncodingStrategy = .iso8601
    try encoder.encode([middle, newest]).write(to: legacyURL, options: .atomic)
    let migratedCount = try migrationStore.migrateLegacyHistoryIfNeeded(from: legacyURL)
    expect(
        migratedCount == 2,
        "legacy history reports are migrated"
    )
    expect(!FileManager.default.fileExists(atPath: legacyURL.path), "legacy history is archived")
    let migratedReports = try migrationStore.load()
    expect(migratedReports.reports.count == 2, "migrated reports are readable")
    let removedReportCount = try migrationStore.removeAll()
    expect(removedReportCount == 2, "clear history removes every saved report")
    let clearedReports = try migrationStore.load()
    expect(clearedReports.reports.isEmpty, "cleared history stays empty")

    try? FileManager.default.removeItem(at: root)
}

private func checkCommandOutputIsBounded() async throws {
    let runner = ProcessCommandRunner()
    let result = try await runner.run(
        executable: URL(fileURLWithPath: "/bin/sh"),
        arguments: ["-c", "/usr/bin/yes x | /usr/bin/head -c 1200000"]
    )

    expect(result.terminationStatus == 0, "large-output command succeeds")
    expect(result.standardOutput.utf8.count == 1_048_576, "command output uses a one-megabyte ring buffer")
    expect(result.standardOutputWasTruncated, "large-output command records truncation")
    expect(result.transcriptWasTruncated, "combined transcript records truncation")
}

private func checkCommandCancellation() async throws {
    let runner = ProcessCommandRunner()
    let task = Task {
        try await runner.run(
            executable: URL(fileURLWithPath: "/bin/sleep"),
            arguments: ["10"]
        )
    }

    try await Task.sleep(nanoseconds: 100_000_000)
    let cancelledAt = Date()
    task.cancel()
    let result = try await task.value
    expect(result.terminationStatus != 0, "cancelled command does not report success")
    expect(Date().timeIntervalSince(cancelledAt) < 3, "cancelled command terminates promptly")
}

checkCleanSummaryParsing()
checkFindingParsingWithColons()
checkArgumentBuilder()
checkStreamingArgumentBuilder()
checkDaemonScanArguments()
checkScannedFileParsing()
checkYaraParsing()
checkYaraArguments()
checkDefinitionFreshness()
checkOutcomeSemantics()
checkEngineUpdatePlanCommands()
try await checkInstallCommand()
try checkDefinitionReadiness()
try await checkGeneratedFreshclamUpdateArguments()
try await checkDaemonReadiness()
try checkGeneratedDaemonConfiguration()
try await checkRestartDaemonService()
try await checkYaraResolutionAndValidation()
try await checkYaraExitOneIsFailure()
try checkScanReportStore()
try await checkCommandOutputIsBounded()
try await checkCommandCancellation()

print("ClamAVCoreChecks passed")
