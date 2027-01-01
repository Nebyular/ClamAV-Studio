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
    let options = ScanOptions(recursive: true, streamCleanFiles: true)
    let arguments = options.clamscanArguments(target: URL(fileURLWithPath: "/tmp/sample"))

    expect(arguments.contains("--verbose"), "streaming scans should request verbose output")
    expect(!arguments.contains("--infected"), "streaming scans should not suppress clean file lines")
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
    expect(limited.outcome == .noThreatsFound, "a file over the size limit is quiet by default")
    var warned = limited
    warned.warnsAboutLargeFiles = true
    expect(warned.outcome == .incomplete, "scan-limit alert makes coverage incomplete when warnings are on")
    let decoded = try? JSONDecoder().decode(ScanReport.self, from: JSONEncoder().encode(warned))
    expect(decoded?.warnsAboutLargeFiles == true, "the choice is saved with the scan")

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

/// An update must be newer and signed by the developer before it replaces anything.
private func checkAppUpdates() async throws {
    expect(VersionComparator.compare("v0.3.0", "0.2.9") == .orderedDescending, "0.3.0 is newer than 0.2.9")
    expect(VersionComparator.compare("v0.10.0", "0.9.0") == .orderedDescending, "0.10 is newer than 0.9")
    expect(VersionComparator.compare("v1.0", "1.0.0") == .orderedSame, "1.0 and 1.0.0 are the same")

    let files = FileManager.default
    let root = files.temporaryDirectory.appendingPathComponent("update-check-\(UUID().uuidString)")
    defer { try? files.removeItem(at: root) }
    func makeApp(_ url: URL, version: String) throws {
        try files.createDirectory(at: url.appendingPathComponent("Contents/MacOS"), withIntermediateDirectories: true)
        try files.copyItem(atPath: "/usr/bin/true", toPath: url.path + "/Contents/MacOS/tool")
        let info: NSDictionary = [
            "CFBundleIdentifier": "io.github.nebyular.clamavstudio",
            "CFBundleExecutable": "tool",
            "CFBundleShortVersionString": version
        ]
        try info.write(to: url.appendingPathComponent("Contents/Info.plist"))
    }
    func version(_ url: URL) -> String? {
        NSDictionary(contentsOf: url.appendingPathComponent("Contents/Info.plist"))?["CFBundleShortVersionString"] as? String
    }

    let installed = root.appendingPathComponent("Applications/Studio.app")
    try makeApp(installed, version: "1.0")
    let source = root.appendingPathComponent("source")
    try makeApp(source.appendingPathComponent("Studio.app"), version: "2.0")
    let runner = ProcessCommandRunner()
    let signed = try await runner.run(
        executable: URL(fileURLWithPath: "/usr/bin/codesign"),
        arguments: ["--force", "--sign", "-", source.appendingPathComponent("Studio.app").path]
    )
    expect(signed.terminationStatus == 0, "the fake update is signed ad hoc")
    let image = root.appendingPathComponent("update.dmg")
    let made = try await runner.run(
        executable: URL(fileURLWithPath: "/usr/bin/hdiutil"),
        arguments: ["create", "-quiet", "-srcfolder", source.path, "-format", "UDZO", image.path]
    )
    expect(made.terminationStatus == 0, "the fake disk image is made")

    let installer = AppUpdateInstaller(
        installedApp: installed,
        bundleIdentifier: "io.github.nebyular.clamavstudio",
        currentVersion: "1.0"
    )
    expect(installer.obstacle == nil, "an app in a writable folder can be replaced")
    do {
        _ = try await installer.prepare(diskImage: image, releaseVersion: "v2.0")
        expect(false, "an update from someone else is refused")
    } catch {
        expect(error.localizedDescription.contains("isn't signed by"), "the refusal is about the signature: \(error)")
    }
    expect(version(installed) == "1.0", "a refused update changes nothing")

    let staged = root.appendingPathComponent("staging/new.app")
    try files.createDirectory(at: staged.deletingLastPathComponent(), withIntermediateDirectories: true)
    do {
        try installer.install(staged)
        expect(false, "installing a missing app fails")
    } catch {}
    expect(version(installed) == "1.0", "the old app is put back when installing fails")
    try makeApp(staged, version: "2.0")
    try installer.install(staged)
    expect(version(installed) == "2.0", "the new app replaces the old one")
    expect(!files.fileExists(atPath: staged.deletingLastPathComponent().path), "the staging folder is removed")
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

private func checkExitTwoWithSummaryIsIncomplete() {
    let summary = ScanSummary(scannedFiles: 178, infectedFiles: 0, totalErrors: 2)
    let incomplete = ScanReport(
        target: URL(fileURLWithPath: "/Users/test"), backend: .clamscan,
        startedAt: Date(), endedAt: Date(), terminationStatus: 2, findings: [],
        summary: summary, transcript: "/tmp/x.bnnsir: Virus(es) detected ERROR\nTotal errors: 2"
    )
    expect(incomplete.outcome == .incomplete, "clamscan exit 2 with a summary is incomplete, not failed")
    expect(!incomplete.resultSummaryText.contains("Virus"), "summary text never echoes raw scanner lines")
    expect(incomplete.resultSummaryText.contains("178 files checked"), "summary text counts checked files")

    let failed = ScanReport(
        target: URL(fileURLWithPath: "/Users/test"), backend: .clamscan,
        startedAt: Date(), endedAt: Date(), terminationStatus: 2, findings: [],
        summary: ScanSummary(), transcript: "ERROR: Can't open file /nope"
    )
    expect(failed.outcome == .failed, "clamscan exit 2 without a summary is a failure")

    let detectionOnly = "/a/b: Heuristics.Limits.Exceeded.MaxFileSize FOUND\n/a/b: Virus(es) detected ERROR\nERROR: real problem"
    var withDetections = failed
    withDetections.transcript = detectionOnly
    expect(withDetections.failureReason == "ERROR: real problem", "diagnostics skip detection lines")

    var cancelled = incomplete
    cancelled.wasCancelled = true
    cancelled.summary.totalErrors = 0
    cancelled.terminationStatus = 0
    expect(cancelled.outcome == .cancelled, "a stopped scan reports cancelled")

    let engineFailure = ScanReport(
        target: URL(fileURLWithPath: "/x"), backend: .engine,
        startedAt: Date(), endedAt: Date(), terminationStatus: 2, findings: [],
        summary: ScanSummary(), transcript: "engine gone"
    )
    expect(engineFailure.outcome == .failed, "engine transport failure is a failed scan")

    let unreadable = ScanReport(
        target: URL(fileURLWithPath: "/x"), backend: .engine,
        startedAt: Date(), endedAt: Date(), terminationStatus: 0, findings: [],
        summary: ScanSummary(scannedFiles: 3, infectedFiles: 0, totalErrors: 0), transcript: "",
        coverage: ScanCoverage(unreadableCount: 1, unreadable: [UnreadableItem(path: "/x/bad", reason: .other)])
    )
    expect(unreadable.outcome == .incomplete, "a file that should be readable but isn't makes a scan incomplete")

    func outcome(_ reasons: [UnreadableReason], scanned: Int = 3, errors: Int? = nil) -> ScanOutcome {
        var coverage = ScanCoverage()
        for (index, reason) in reasons.enumerated() {
            coverage.recordUnreadable(UnreadableItem(path: "/x/\(index)", reason: reason))
        }
        return ScanReport(
            target: URL(fileURLWithPath: "/x"), backend: .engine,
            startedAt: Date(), endedAt: Date(), terminationStatus: 0, findings: [],
            summary: ScanSummary(scannedFiles: scanned, infectedFiles: 0, totalErrors: errors ?? coverage.unreadableCount),
            transcript: "", coverage: coverage
        ).outcome
    }
    expect(outcome([.permission, .protectedByMacOS]) == .noThreatsFound, "files macOS denies don't make a scan incomplete")
    expect(outcome([.missing]) == .noThreatsFound, "vanished files don't make a scan incomplete")
    expect(outcome([.missing], scanned: 0) == .noThreatsFound, "a scan whose only file vanished passes")
    expect(outcome([.permission], scanned: 0) == .incomplete, "a scan denied everything isn't an all-clear")
    expect(outcome([.permission, .missing, .other]) == .incomplete, "a real read error still counts beside excused ones")
    expect(outcome([.permission], errors: 2) == .incomplete, "an engine error still counts beside a denied file")

    func large(_ names: [String], scanned: Int? = 5, target: String = "/x", warn: Bool? = nil, signature: String = "Heuristics.Limits.Exceeded.MaxFileSize") -> ScanReport {
        var report = ScanReport(
            target: URL(fileURLWithPath: target), backend: .engine,
            startedAt: Date(), endedAt: Date(), terminationStatus: 0,
            findings: names.map { ThreatFinding(filePath: $0, signature: signature, rawLine: $0) },
            summary: ScanSummary(scannedFiles: scanned, infectedFiles: 0, totalErrors: 0), transcript: ""
        )
        report.warnsAboutLargeFiles = warn
        return report
    }
    expect(large(["/x/a"]).outcome == .noThreatsFound, "large files are quiet by default")
    expect(large(["/x/a"]).resultSummaryText.contains("1 file too large"), "a quiet large file is still mentioned")
    expect(large(["/x/a"], warn: true).outcome == .incomplete, "large files warn when asked to")
    expect(large(["/x/a"], target: "/x/a").outcome == .incomplete, "a chosen file that is too large isn't an all-clear")
    expect(large(["/x/a", "/x/b"], scanned: 2).outcome == .incomplete, "a scan of only large files isn't an all-clear")
    expect(large(["/x/a"], signature: "Heuristics.Limits.Exceeded.MaxRecursion").outcome == .incomplete, "other limits still warn")
    expect(large(["/x/a"], signature: "Heuristics.Encrypted.Zip").outcome == .incomplete, "encrypted files still warn")
    var pair = large(["/x/a"])
    pair.targets = [URL(fileURLWithPath: "/x/a"), URL(fileURLWithPath: "/x/b")]
    expect(pair.outcome == .incomplete, "one large download among several is reported")

    let saved = ScanReport(
        target: URL(fileURLWithPath: "/x"), backend: .engine,
        startedAt: Date(), endedAt: Date(), terminationStatus: 0, findings: [],
        summary: ScanSummary(scannedFiles: 3, infectedFiles: 0, totalErrors: 1), transcript: "",
        coverage: ScanCoverage(unreadableCount: 1, unreadable: [UnreadableItem(path: "/x/locked", reason: .permission)])
    )
    expect(saved.outcome == .noThreatsFound, "reports saved before this change follow the same rule")
}

private func checkInjectedFindingsAreRejected() {
    expect(ClamAVService.parseFinding(from: "victim.txt: Win.Test.Fake FOUND") == nil, "relative-path detections are ignored")
    expect(ClamAVService.parseFinding(from: "/tmp/eicar.com: Eicar-Test-Signature FOUND") != nil, "absolute-path detections parse")
}

private func checkUnreadableClassification() {
    let home = "/Users/test"
    expect(UnreadableReason.classify(errno: EPERM, path: "/Users/test/Downloads", home: home) == .permission, "Downloads is the user's to grant")
    expect(UnreadableReason.classify(errno: EPERM, path: "/Users/test/Library/Application Support/CallHistoryDB", home: home) == .protectedByMacOS, "app data is macOS-private")
    expect(UnreadableReason.classify(errno: EPERM, path: "/private/var/folders/yg/x/T/com.apple.trustd/TemporaryItems", home: home) == .protectedByMacOS, "service temp folders are macOS-private")
    expect(UnreadableReason.classify(errno: ENOENT, path: "/Users/test/Library/x", home: home) == .missing, "missing stays missing")

    var coverage = ScanCoverage()
    coverage.recordUnreadable(UnreadableItem(path: "/a", reason: .protectedByMacOS))
    coverage.recordUnreadable(UnreadableItem(path: "/b", reason: .permission))
    expect(coverage.unreadableCount == 1 && coverage.protectedByMacOSCount == 1, "macOS-private items are counted separately")
}

private func checkClamdVerdictParsing() {
    expect(ClamdClient.parseVerdict("fd[12]: OK") == .clean, "clamd OK")
    expect(ClamdClient.parseVerdict("fd[12]: Eicar-Test-Signature FOUND") == .found(signature: "Eicar-Test-Signature"), "clamd FOUND")
    expect(ClamdClient.parseVerdict("fd[12]: Can't open file ERROR") == .error(message: "Can't open file"), "clamd ERROR")
}

/// Plays back each tool's own wording for files it couldn't read.
private func checkScannerReadErrors() async throws {
    let fm = FileManager.default
    let root = fm.temporaryDirectory.appendingPathComponent("read errors: \(UUID().uuidString)").resolvingSymlinksInPath()
    try fm.createDirectory(at: root, withIntermediateDirectories: true)
    let good = root.appendingPathComponent("good").path, denied = root.appendingPathComponent("denied").path, gone = root.appendingPathComponent("gone").path
    try "x".write(toFile: good, atomically: true, encoding: .utf8)
    try "x".write(toFile: denied, atomically: true, encoding: .utf8)
    try fm.setAttributes([.posixPermissions: 0], ofItemAtPath: denied)
    defer { try? fm.removeItem(at: root) }

    func run(_ output: [String], exit status: Int, yara: Bool = false, target: URL? = nil) async throws -> ScanReport {
        let script = root.appendingPathComponent("tool.sh")
        let body = "#!/bin/sh\ncat <<'EOT'\n" + output.joined(separator: "\n") + "\nEOT\nexit \(status)\n"
        try body.write(to: script, atomically: true, encoding: .utf8)
        try fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: script.path)
        let service = ClamAVService()
        if yara {
            return try await service.scanYara(target: target ?? root, options: YaraScanOptions(ruleFiles: [script], recursive: true), executable: script) { _ in }
        }
        return await ScanRunner().run(
            scope: ScanScope(targets: [ScanTargetSpec(target ?? root)], exclusions: [ExclusionRule("tool.sh")]),
            engine: .clamscan(executable: script, databasePath: nil), preset: .custom, recorder: ScanProgressRecorder()
        )
    }
    func summary(_ errors: Int, scanned: Int = 1) -> [String] {
        ["----------- SCAN SUMMARY -----------", "Scanned files: \(scanned)", "Infected files: 0", "Total errors: \(errors)"]
    }

    var report = try await run(["\(denied): Access denied"] + summary(1, scanned: 0), exit: 2, target: URL(fileURLWithPath: denied))
    expect(report.outcome == .incomplete, "a denied target isn't an all-clear")
    report = try await run(["\(good): Access denied"] + summary(1), exit: 2)
    expect(report.outcome == .incomplete, "a tool that can't read what the app can is still a problem")
    report = try await run(["\(denied): Access denied"] + summary(2), exit: 2)
    expect(report.outcome == .incomplete, "an error the tool counts but doesn't name still counts")
    report = try await run(["ERROR: Can't get file status"], exit: 2)
    expect(report.outcome == .failed, "a scan that never ran is still failed")

    report = try await run(["\(denied): Access denied", "\(gone): No such file or directory", "WARNING: \(gone): Can't access file"] + summary(1), exit: 2)
    expect(report.outcome == .noThreatsFound && report.coverage?.goneCount == 1 && report.coverage?.deniedCount == 1, "clamscan: denied and vanished files pass")

    report = try await run(["error scanning \(gone): could not open file"], exit: 1, yara: true, target: URL(fileURLWithPath: gone))
    expect(report.outcome == .noThreatsFound, "YARA: a vanished target passes")
    report = try await run(["error: rule is broken", "error scanning \(gone): could not open file"], exit: 1, yara: true)
    expect(report.outcome == .failed, "YARA: other errors still fail")

    let unplugged = FileEnumerator().enumerate(ScanScope(targets: [ScanTargetSpec(URL(fileURLWithPath: "/Volumes/\(UUID().uuidString)/Photos"))])) { _ in }
    expect(unplugged.unreadable.first?.reason == .other, "an unplugged drive isn't a vanished file")
}

private func checkThreatReview() {
    func report(_ path: String, threat: Bool, ignored: Bool = false) -> ScanReport {
        let finding = ThreatFinding(
            filePath: path,
            signature: "Eicar-Test-Signature",
            rawLine: "\(path): Eicar-Test-Signature FOUND",
            kind: .malware,
            ignoredAt: ignored ? Date() : nil
        )
        return ScanReport(
            target: URL(fileURLWithPath: path),
            startedAt: Date(),
            endedAt: Date(),
            terminationStatus: threat ? 1 : 0,
            findings: threat ? [finding] : [],
            summary: ScanSummary(scannedFiles: 1, infectedFiles: threat ? 1 : 0),
            transcript: ""
        )
    }
    func pending(_ reports: [ScanReport], quarantined: Set<String> = [], exists: Bool = true) -> [String] {
        ThreatReview.unresolved(reports: reports, quarantinedPaths: quarantined, fileExists: { _ in exists }).map(\.filePath)
    }
    let bad = report("/tmp/bad", threat: true)
    expect(pending([report("/tmp/other", threat: false), bad]) == ["/tmp/bad"], "a clean scan of another file keeps the earlier threat")
    expect(pending([report("/tmp", threat: false), bad]) == ["/tmp/bad"], "a clean folder scan keeps the threat, because it may have skipped the file")
    expect(pending([report("/tmp/bad", threat: false), bad]).isEmpty, "a clean scan of the same file clears its threat")
    var mixed = report("/tmp/other", threat: false)
    mixed.targets = [URL(fileURLWithPath: "/tmp/other"), URL(fileURLWithPath: "/tmp/bad")]
    mixed.coverage = ScanCoverage()
    mixed.coverage?.recordUnreadable(UnreadableItem(path: "/tmp/bad", reason: .permission))
    expect(pending([mixed, bad]) == ["/tmp/bad"], "a scan that was denied the file doesn't clear its threat")
    expect(pending([bad, bad]).count == 1, "a file found twice is listed once")
    expect(pending([report("/tmp/bad", threat: true, ignored: true), bad]).isEmpty, "ignoring the newest result is enough")
    expect(pending([bad, report("/tmp/bad", threat: true, ignored: true)]).count == 1, "a later scan brings an ignored threat back")
    expect(pending([bad], quarantined: ["/tmp/bad"]).isEmpty, "a quarantined file needs no decision")
    expect(pending([bad], exists: false).isEmpty, "a deleted file needs no decision")
}

func checkDownloadFiles() {
    for path in ["/d/a.zip.crdownload", "/d/a.zip.part", "/d/a.zip.download", "/d/a.zip.download/a.zip", "/d/A.CRDOWNLOAD"] {
        expect(DownloadFiles.isPartial(path), "unfinished download: \(path)")
    }
    for path in ["/d/a.zip", "/d/download", "/d/part.txt", "/Users/x/Downloads/a.dmg"] {
        expect(!DownloadFiles.isPartial(path), "finished download: \(path)")
    }
    let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    defer { try? FileManager.default.removeItem(at: url) }
    try? Data("one".utf8).write(to: url)
    let first = DownloadFiles.stamp(url.path)
    expect(first?.size == 3 && first == DownloadFiles.stamp(url.path), "an unchanged file keeps its stamp")
    try? Data("longer".utf8).write(to: url)
    expect(first != DownloadFiles.stamp(url.path), "a changed file gets a new stamp")
    expect(DownloadFiles.stamp(url.deletingLastPathComponent().path) == nil, "folders have no stamp")
}

func checkExclusionsAndTargets() {
    let home = "/Users/test"
    expect(ExclusionRule("/System").matches(path: "/System/Library/X", name: "X", home: home), "path prefix exclusion")
    expect(!ExclusionRule("/System").matches(path: "/SystemX", name: "SystemX", home: home), "prefix needs a separator")
    expect(ExclusionRule("~/Library/Caches/com.apple.*").matches(path: "/Users/test/Library/Caches/com.apple.Safari", name: "com.apple.Safari", home: home), "home-relative glob")
    expect(ExclusionRule("*.photoslibrary").matches(path: "/a/Photos Library.photoslibrary", name: "Photos Library.photoslibrary", home: home), "name glob")

    let scope = ScanScope(targets: [
        ScanTargetSpec(URL(fileURLWithPath: "/Users/test/Downloads")),
        ScanTargetSpec(URL(fileURLWithPath: "/Users/test")),
        ScanTargetSpec(URL(fileURLWithPath: "/Applications"))
    ])
    expect(scope.normalizedTargets.map(\.url.path) == ["/Users/test", "/Applications"], "nested targets are scanned once")

    let options = ScanOptions(fileListPath: URL(fileURLWithPath: "/tmp/list.txt"))
    let arguments = options.clamscanArguments(target: URL(fileURLWithPath: "/ignored"))
    expect(arguments.contains("--file-list=/tmp/list.txt"), "file list argument")
    expect(!arguments.contains("/ignored") && !arguments.contains(where: { $0.hasPrefix("--recursive") }), "file list replaces target and recursion")
}

private func checkFileEnumerator() throws {
    let root = FileManager.default.temporaryDirectory.appendingPathComponent("enum-\(UUID().uuidString)")
    let fm = FileManager.default
    try fm.createDirectory(at: root.appendingPathComponent("keep/deeper"), withIntermediateDirectories: true)
    try fm.createDirectory(at: root.appendingPathComponent("skipme"), withIntermediateDirectories: true)
    try fm.createDirectory(at: root.appendingPathComponent("locked"), withIntermediateDirectories: true)
    try "a".write(to: root.appendingPathComponent("a.txt"), atomically: true, encoding: .utf8)
    try "b".write(to: root.appendingPathComponent("keep/deeper/b.sh"), atomically: true, encoding: .utf8)
    try "c".write(to: root.appendingPathComponent("skipme/c.txt"), atomically: true, encoding: .utf8)
    try "d".write(to: root.appendingPathComponent("locked/d.txt"), atomically: true, encoding: .utf8)
    try fm.createSymbolicLink(at: root.appendingPathComponent("link.txt"), withDestinationURL: root.appendingPathComponent("a.txt"))
    try fm.setAttributes([.posixPermissions: 0], ofItemAtPath: root.appendingPathComponent("locked").path)
    defer {
        try? fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: root.appendingPathComponent("locked").path)
        try? fm.removeItem(at: root)
    }

    var seen: [String] = []
    let coverage = FileEnumerator(home: NSHomeDirectory()).enumerate(
        ScanScope(targets: [ScanTargetSpec(root)], exclusions: [ExclusionRule("skipme")])
    ) { seen.append(URL(fileURLWithPath: $0.path).lastPathComponent) }
    expect(Set(seen) == ["a.txt", "b.sh"], "enumerator finds regular files, skips symlinks and exclusions (got \(seen))")
    expect(coverage.excludedItems == 1, "excluded folder counted")
    expect(coverage.unreadableCount == 1 && coverage.unreadable.first?.reason == .permission, "locked folder reported as a permission problem (\(coverage.unreadable) tmp=\(FileManager.default.temporaryDirectory.resolvingSymlinksInPath().path))")

    var shallow: [String] = []
    FileEnumerator().enumerate(ScanScope(targets: [ScanTargetSpec(root)], recursive: false)) { shallow.append($0.path) }
    expect(shallow.count == 1, "non-recursive scan only lists top-level files")

    var risky: [String] = []
    FileEnumerator().enumerate(ScanScope(targets: [ScanTargetSpec(root, riskyFilesOnly: true)], exclusions: [ExclusionRule("skipme")])) {
        risky.append(URL(fileURLWithPath: $0.path).lastPathComponent)
    }
    expect(risky == ["b.sh"], "risky-only targets keep scripts and skip plain text")
}

private func checkManagedConfiguration() {
    let configuration = ManagedClamdConfiguration(
        directory: URL(fileURLWithPath: "/Users/test/Library/Application Support/ClamAV Studio/Engine"),
        databaseDirectory: URL(fileURLWithPath: "/opt/homebrew/var/lib/clamav"),
        maxThreads: 8
    )
    let text = configuration.renderedConfiguration()
    expect(text.contains("LocalSocket /Users/test/Library/Application Support/ClamAV Studio/Engine/clamd.sock"), "private socket")
    expect(text.contains("MaxFileSize 400M") && text.contains("MaxScanTime 120000"), "standard size limit")
    var bigger = configuration
    bigger.sizeLimit = .maximum
    expect(bigger.renderedConfiguration().contains("MaxFileSize 2047M") && bigger.renderedConfiguration().contains("MaxScanTime 600000"), "maximum size limit")
    func clamscan(_ limit: ScanSizeLimit, unwanted: Bool = false) -> [String] {
        ScanOptions(sizeLimit: limit, detectsUnwantedApps: unwanted).clamscanArguments(target: URL(fileURLWithPath: "/x"))
    }
    expect(clamscan(.standard).contains("--max-filesize=400M") && clamscan(.standard).contains("--scan-archive=yes"), "clamscan uses the size limit and opens archives")
    expect(clamscan(.maximum).contains("--max-filesize=2047M") && clamscan(.maximum).contains("--max-scantime=600000"), "bigger files get more time")
    expect(text.contains("DetectPUA no") && clamscan(.standard).contains("--detect-pua=no"), "unwanted apps are left alone by default")
    bigger.detectsUnwantedApps = true
    expect(bigger.renderedConfiguration().contains("DetectPUA yes") && clamscan(.standard, unwanted: true).contains("--detect-pua=yes"), "unwanted apps are reported when asked for")
    expect(text.contains("MaxThreads 8") && text.contains("Foreground yes"), "threads and foreground")
    let long = ManagedClamdConfiguration(
        directory: URL(fileURLWithPath: "/Users/" + String(repeating: "x", count: 90) + "/Engine"),
        databaseDirectory: URL(fileURLWithPath: "/db"), maxThreads: 1
    )
    expect(long.socketPath.hasPrefix("/tmp/clamav-studio-"), "long socket paths fall back to /tmp")
}

/// A tiny signature database keeps this quick: what matters is which files
/// each engine agrees to read, and that Stop doesn't wait for a big one.
private func checkSizeLimits() async throws {
    guard ProcessInfo.processInfo.environment["CLAMAV_STUDIO_INTEGRATION"] == "1" else { return }
    let installation = await ClamAVService().detectInstallation()
    guard let clamd = installation.daemon, let clamscan = installation.scanner else { return }
    let fm = FileManager.default
    let root = URL(fileURLWithPath: "/private/tmp/cs-size-\(getpid())")
    let files = root.appendingPathComponent("files"), database = root.appendingPathComponent("db")
    for folder in [files, database] { try fm.createDirectory(at: folder, withIntermediateDirectories: true) }
    defer { try? fm.removeItem(at: root) }
    try "Test.Needle:0:*:4e4545444c455f434c414d5f53545544494f\n"
        .write(to: database.appendingPathComponent("t.ndb"), atomically: true, encoding: .utf8)
    // Sparse, so it takes no real disk space. The needle sits past 400 MB.
    let big = files.appendingPathComponent("big.bin")
    fm.createFile(atPath: big.path, contents: Data("data".utf8))
    let handle = try FileHandle(forWritingTo: big)
    try handle.truncate(atOffset: 600 << 20)
    try handle.seek(toOffset: 550 << 20)
    handle.write(Data("NEEDLE_CLAM_STUDIO".utf8))
    try handle.close()

    let scope = ScanScope(targets: [ScanTargetSpec(files)])
    for (limit, expected) in [(ScanSizeLimit.standard, ScanOutcome.incomplete), (.large, .threatsFound)] {
        let engine = ManagedClamdEngine(daemonExecutable: clamd, configuration: ManagedClamdConfiguration(
            directory: root.appendingPathComponent(limit.rawValue), databaseDirectory: database, maxThreads: 2, sizeLimit: limit
        ))
        let fast = await ScanRunner().run(scope: scope, engine: .managed(engine, workers: 2), preset: .custom, recorder: ScanProgressRecorder())
        expect(fast.outcome == expected, "engine with \(limit): \(fast.outcome) \(fast.failureReason)")
        await engine.stop()
        let slow = await ScanRunner().run(
            scope: scope,
            engine: .clamscan(executable: clamscan, databasePath: database, sizeLimit: limit),
            preset: .custom, recorder: ScanProgressRecorder()
        )
        expect(slow.outcome == expected, "clamscan with \(limit): \(slow.outcome)")
    }
}

/// Stop while the engine is busy with one file, using a server that never answers.
private func checkStopDuringFile() async throws {
    let root = URL(fileURLWithPath: "/private/tmp/cs-stop-\(getpid())")
    try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: root) }
    let path = root.appendingPathComponent("s").path
    let server = socket(AF_UNIX, SOCK_STREAM, 0)
    defer { close(server) }
    var address = sockaddr_un()
    address.sun_family = sa_family_t(AF_UNIX)
    withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: path.utf8) }
    let bound = withUnsafePointer(to: &address) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(server, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
    }
    expect(bound == 0 && listen(server, 4) == 0, "test server listens")

    let fd = open("/etc/hosts", O_RDONLY)
    defer { close(fd) }
    let started = Date()
    do {
        _ = try ClamdClient(socketPath: path).scan(fileDescriptor: fd, isCancelled: { Date().timeIntervalSince(started) > 0.5 })
        expect(false, "a stopped file has no verdict")
    } catch {
        expect(error is CancellationError, "Stop interrupts a file: \(error)")
    }
    expect(Date().timeIntervalSince(started) < 3, "Stop is quick")
}

/// Real ClamAV integration. Runs only with CLAMAV_STUDIO_INTEGRATION=1.
private func checkEngineIntegration() async throws {
    guard ProcessInfo.processInfo.environment["CLAMAV_STUDIO_INTEGRATION"] == "1" else { return }
    let service = ClamAVService()
    let installation = await service.detectInstallation()
    guard let clamd = installation.daemon, let clamscan = installation.scanner, let database = installation.signatureDatabase else {
        print("Skipping engine integration: ClamAV is not installed.")
        return
    }

    let fm = FileManager.default
    let root = fm.temporaryDirectory.appendingPathComponent("engine-\(UUID().uuidString)")
    try fm.createDirectory(at: root.appendingPathComponent("sub"), withIntermediateDirectories: true)
    try fm.createDirectory(at: root.appendingPathComponent("locked"), withIntermediateDirectories: true)
    let eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    try eicar.write(to: root.appendingPathComponent("sub/eicar.com"), atomically: true, encoding: .ascii)
    for index in 0..<50 {
        try "clean \(index)".write(to: root.appendingPathComponent("clean-\(index).txt"), atomically: true, encoding: .utf8)
    }
    try "x".write(to: root.appendingPathComponent("locked/x.txt"), atomically: true, encoding: .utf8)
    try fm.setAttributes([.posixPermissions: 0], ofItemAtPath: root.appendingPathComponent("locked").path)
    defer {
        try? fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: root.appendingPathComponent("locked").path)
        try? fm.removeItem(at: root)
    }

    let engineDirectory = fm.temporaryDirectory.appendingPathComponent("cs-engine-\(UUID().uuidString.prefix(8))")
    let engine = ManagedClamdEngine(
        daemonExecutable: clamd,
        configuration: ManagedClamdConfiguration(
            directory: engineDirectory,
            databaseDirectory: database,
            certsDirectory: nil,
            maxThreads: 4
        )
    )
    defer { Task { await engine.stop() } }

    let scope = ScanScope(targets: [ScanTargetSpec(root)])
    let started = Date()
    let report = await ScanRunner().run(scope: scope, engine: .managed(engine, workers: 4), preset: .custom, recorder: ScanProgressRecorder())
    print("engine scan: \(report.outcome.displayName) — \(report.resultSummaryText) in \(String(format: "%.1f", Date().timeIntervalSince(started)))s")
    expect(report.malwareFindings.count == 1, "engine finds EICAR (\(report.transcript))")
    expect(report.unreadableCount == 1, "engine reports the locked folder")
    expect(report.summary.scannedFiles == 51, "engine scanned every readable file")
    expect(report.outcome == .threatsFound, "engine outcome")

    let warm = Date()
    let again = await ScanRunner().run(scope: scope, engine: .managed(engine, workers: 4), preset: .custom, recorder: ScanProgressRecorder())
    expect(again.malwareFindings.count == 1, "warm engine rescan")
    print("warm engine rescan: \(String(format: "%.2f", Date().timeIntervalSince(warm)))s")
    let lockedOnly = ScanScope(targets: [ScanTargetSpec(root)], exclusions: [ExclusionRule("sub")])
    let passed = await ScanRunner().run(scope: lockedOnly, engine: .managed(engine, workers: 4), preset: .custom, recorder: ScanProgressRecorder())
    print("engine with denied files: \(passed.outcome.displayName) — \(passed.resultSummaryText)")
    expect(passed.outcome == .noThreatsFound, "engine passes with denied files")
    await engine.stop()

    let fallback = await ScanRunner().run(
        scope: scope,
        engine: .clamscan(executable: clamscan, databasePath: nil),
        preset: .custom,
        recorder: ScanProgressRecorder()
    )
    print("clamscan fallback: \(fallback.outcome.displayName) — \(fallback.resultSummaryText)")
    expect(fallback.malwareFindings.count == 1, "clamscan file-list finds EICAR")
    expect(fallback.outcome == .threatsFound, "clamscan fallback outcome")

    // The same folder without the threat: the locked folder alone must not spoil it.
    try fm.removeItem(at: root.appendingPathComponent("sub/eicar.com"))
    try "x".write(to: root.appendingPathComponent("locked.txt"), atomically: true, encoding: .utf8)
    try fm.setAttributes([.posixPermissions: 0], ofItemAtPath: root.appendingPathComponent("locked.txt").path)
    let clean = await ScanRunner().run(
        scope: scope,
        engine: .clamscan(executable: clamscan, databasePath: nil),
        preset: .custom,
        recorder: ScanProgressRecorder()
    )
    print("clamscan with denied files: \(clean.outcome.displayName) — \(clean.resultSummaryText)")
    expect(clean.outcome == .noThreatsFound && clean.coverage?.deniedCount == 2, "clamscan passes with denied files")
}

private func checkOldReports() throws {
    let report = ScanReport(
        target: URL(fileURLWithPath: "/x"), backend: .clamscan, startedAt: Date(), endedAt: Date(),
        terminationStatus: 0, findings: [], summary: ScanSummary(scannedFiles: 1), transcript: ""
    )
    let json = String(decoding: try JSONEncoder().encode(report), as: UTF8.self)
        .replacingOccurrences(of: "\"clamscan\"", with: "\"clamdscan\"")
        .replacingOccurrences(of: "{\"", with: "{\"profile\":\"multiscan\",\"", options: .anchored)
    expect(json.contains("clamdscan") && json.contains("multiscan"), "the sample looks like a 0.2 report")
    let old = try JSONDecoder().decode(ScanReport.self, from: Data(json.utf8))
    expect(old.backend == .clamscan, "daemon mode reports from 0.2 still open")
}

private func checkAllowedFiles() throws {
    let fm = FileManager.default
    let root = fm.temporaryDirectory.appendingPathComponent("allowed-\(UUID().uuidString)")
    try fm.createDirectory(at: root, withIntermediateDirectories: true)
    defer { try? fm.removeItem(at: root) }
    let file = root.appendingPathComponent("tool"), other = root.appendingPathComponent("other")
    try Data("tool".utf8).write(to: file)
    try Data("other".utf8).write(to: other)
    func report(_ files: [URL]) -> ScanReport {
        ScanReport(
            target: root, backend: .engine, startedAt: Date(), endedAt: Date(), terminationStatus: 1,
            findings: files.map { ThreatFinding(filePath: $0.path, signature: "Win.Tool.X-1", rawLine: "", kind: .malware) },
            summary: ScanSummary(scannedFiles: 5, infectedFiles: files.count), transcript: ""
        )
    }
    let store = root.appendingPathComponent("list.json")
    let hash = try FileDigest.sha256(of: file)
    try AllowedFiles.save([AllowedFile(sha256: hash, path: file.path, signature: "Win.Tool.X-1")], to: store)
    let allowed = AllowedFiles(contentsOf: store)
    let passed = allowed.apply(to: report([file]))
    expect(passed.outcome == .noThreatsFound && passed.summary.infectedFiles == 0, "an always-ignored file isn't a threat (\(passed.outcome))")
    expect(passed.resultSummaryText.contains("always ignore"), "the ignored file is still mentioned")
    let mixed = allowed.apply(to: report([file, other]))
    expect(mixed.outcome == .threatsFound && mixed.malwareFindings.map(\.filePath) == [other.path], "other threats still count")
    expect(ThreatReview.unresolved(reports: [passed, report([file])], quarantinedPaths: [], fileExists: { _ in true }).isEmpty, "an earlier detection of it is settled")

    let recorder = ScanProgressRecorder(allowed: allowed)
    for finding in report([file, other]).findings { recorder.found(finding) }
    expect(recorder.snapshot.findings.map(\.filePath) == [other.path], "the live view never shows an ignored file")

    try Data("changed".utf8).write(to: file)
    expect(allowed.apply(to: report([file])).outcome == .threatsFound, "a changed file is reported again")
    try Data("broken".utf8).write(to: store)
    expect(AllowedFiles(contentsOf: store).isEmpty, "a damaged list ignores nothing")
}

private func checkDefinitionStamp() throws {
    let root = FileManager.default.temporaryDirectory.appendingPathComponent("stamp-\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: root) }
    let stamp = DefinitionCheckStamp(directory: root)
    expect(stamp.isDue(), "never checked is due")
    stamp.record()
    expect(!stamp.isDue(), "just checked isn't due")
    expect(stamp.isDue(now: Date().addingTimeInterval(25 * 3600)), "due again the next day")
    expect(stamp.isDue(now: Date().addingTimeInterval(-3600)), "a clock set back doesn't block updates")
}

private func checkThreatExplanations() {
    func title(_ signature: String) -> String { ThreatExplanation(signature: signature).title }
    expect(title("Win.Ransomware.WannaCry-123-0") == "Ransomware", "ransomware")
    expect(title("Osx.Trojan.Generic-1") == "Trojan", "trojan")
    expect(title("Win.Test.EICAR_HDB-1") == "Test file" && title("Eicar-Test-Signature") == "Test file", "EICAR")
    expect(title("PUA.Osx.Adware.Genieo-1") == "Unwanted app: adware", "unwanted app")
    expect(title("PUA.Win.Packer.Upx-1") == "Unwanted app: disguised program", "packer")
    expect(title("Heuristics.Phishing.Email.SpoofedDomain") == "Phishing", "heuristic phishing")
    expect(title("YARA:my_trojan_rule") == "Matches one of your YARA rules", "YARA")
    expect(title("Win.Malware.Worm-1") == "Malware", "a family name isn't read as a kind")
    expect(title("Something") == "Known threat", "unknown names")
    expect(ThreatExplanation(signature: "Win.Trojan.X-1").platformNote?.contains("Windows") == true, "platform")
    expect(ThreatExplanation.virusTotalURL(sha256: String(repeating: "aB", count: 32))?.absoluteString == "https://www.virustotal.com/gui/file/" + String(repeating: "ab", count: 32), "VirusTotal address has only the hash")
    expect(ThreatExplanation.virusTotalURL(sha256: "../etc") == nil, "only a hash is accepted")
}

private func checkStartupItems() throws {
    let root = FileManager.default.temporaryDirectory.appendingPathComponent("startup-\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: root) }
    func item(_ plist: [String: Any], disabled: Set<String> = []) throws -> StartupItem? {
        let url = root.appendingPathComponent("test.plist")
        try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0).write(to: url)
        return StartupItems.item(at: url, location: .user, disabledLabels: disabled)
    }
    let apple = try item(["Label": "a", "ProgramArguments": ["/bin/ls", "-l"], "RunAtLoad": true])
    expect(apple?.signer == .apple && apple?.opensAtLogin == true, "Apple's tools are recognised")
    let missing = try item(["Label": "b", "Program": "/nope/gone"], disabled: ["b"])
    expect(missing?.signer == .missing && missing?.isTurnedOff == true && missing?.opensAtLogin == false, "missing program, turned off")
    let script = root.appendingPathComponent("run.sh")
    try "#!/bin/sh\n".write(to: script, atomically: true, encoding: .utf8)
    let shell = try item(["Label": "c", "ProgramArguments": ["/bin/sh", script.path]])
    expect(shell?.signer == .script && shell?.programPath == script.path, "a script isn't credited to Apple")
    let unsigned = try item(["Label": "d", "ProgramArguments": [script.path]])
    expect(unsigned?.signer == .unsigned, "unsigned program")
    expect(StartupItems.disabledLabels(in: "\t\"x.y\" => disabled\n\t\"z\" => enabled\n\t\"old\" => true") == ["x.y", "old"], "launchctl's disabled list")
}

/// Stops a scan's record part way, then carries on.
private func checkResume() async throws {
    let fm = FileManager.default
    let root = fm.temporaryDirectory.appendingPathComponent("resume-\(UUID().uuidString)").resolvingSymlinksInPath()
    try fm.createDirectory(at: root, withIntermediateDirectories: true)
    defer { try? fm.removeItem(at: root) }
    for name in ["a", "b", "c"] { try Data(name.utf8).write(to: root.appendingPathComponent(name)) }
    let saved = root.appendingPathComponent("point.resume")

    // Stands in for clamscan: every file in the list is clean.
    let tool = root.appendingPathComponent("tool.sh")
    try """
    #!/bin/sh
    for a in "$@"; do case "$a" in --file-list=*) list="${a#--file-list=}";; esac; done
    while read -r f; do echo "$f: OK"; done < "$list"
    echo "----------- SCAN SUMMARY -----------"
    echo "Scanned files: $(wc -l < "$list")"
    echo "Infected files: 0"
    """.write(to: tool, atomically: true, encoding: .utf8)
    try fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: tool.path)
    let scope = ScanScope(targets: [ScanTargetSpec(root)], exclusions: [ExclusionRule("tool.sh"), ExclusionRule("*.resume")])
    func scan(_ point: ScanResumePoint?) async -> ScanReport {
        await ScanRunner().run(scope: scope, engine: .clamscan(executable: tool, databasePath: nil), preset: .full, recorder: ScanProgressRecorder(), resume: point)
    }

    let point = ScanResumePoint()
    let first = await scan(point)
    expect(first.outcome == .noThreatsFound && point.count == 3, "clean files are remembered (\(first.outcome), \(point.count))")
    try point.save(to: saved)
    try Data("changed".utf8).write(to: root.appendingPathComponent("b"))
    try Data("new".utf8).write(to: root.appendingPathComponent("d"))
    let loaded = ScanResumePoint.load(from: saved)
    expect(loaded?.count == 3, "the resume point is saved and loaded")
    let second = await scan(loaded)
    expect(second.summary.scannedFiles == 2 && second.coverage?.alreadyCheckedCount == 2, "only changed and new files are scanned again (\(String(describing: second.summary.scannedFiles)))")
    expect(second.outcome == .noThreatsFound && second.resultSummaryText.contains("2 files checked before"), "resumed result")
    let third = await scan(loaded)
    expect(third.outcome == .noThreatsFound, "nothing left to check is a finished scan (\(third.outcome))")
    expect(ScanResumePoint.load(from: saved, now: Date().addingTimeInterval(8 * 86400)) == nil, "old resume points expire")
    try Data("junk junk junk junk junk".utf8).write(to: saved)
    expect(ScanResumePoint.load(from: saved) == nil, "a damaged resume point is ignored")
}

try checkOldReports()
try checkAllowedFiles()
try checkDefinitionStamp()
checkThreatExplanations()
try checkStartupItems()
try await checkResume()
checkCleanSummaryParsing()
checkFindingParsingWithColons()
checkArgumentBuilder()
checkStreamingArgumentBuilder()
checkScannedFileParsing()
checkYaraParsing()
checkYaraArguments()
checkDefinitionFreshness()
checkOutcomeSemantics()
checkEngineUpdatePlanCommands()
try await checkInstallCommand()
try await checkAppUpdates()
try checkDefinitionReadiness()
try await checkGeneratedFreshclamUpdateArguments()
try await checkYaraResolutionAndValidation()
try await checkYaraExitOneIsFailure()
try checkScanReportStore()
try await checkCommandOutputIsBounded()
try await checkCommandCancellation()
checkExitTwoWithSummaryIsIncomplete()
checkInjectedFindingsAreRejected()
checkClamdVerdictParsing()
checkUnreadableClassification()
checkExclusionsAndTargets()
try await checkScannerReadErrors()
try await checkStopDuringFile()
try await checkSizeLimits()
checkThreatReview()
checkDownloadFiles()
try checkFileEnumerator()
checkManagedConfiguration()
try await checkEngineIntegration()

print("ClamAVCoreChecks passed")
