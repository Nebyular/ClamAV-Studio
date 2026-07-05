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

    func run(executable: URL, arguments: [String]) async throws -> CommandResult {
        self.executable = executable
        self.arguments = arguments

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
        try await run(executable: executable, arguments: arguments)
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
    /Users/jack/Samples/archive:2026/eicar.com: Win.Test.EICAR_HDB-1 FOUND

    ----------- SCAN SUMMARY -----------
    Scanned files: 1
    Infected files: 1
    Time: 0.008 sec (0 m 0 s)
    """

    let parsed = ClamAVService.parseClamscanTranscript(transcript)

    expect(parsed.findings.count == 1, "finding count")
    expect(parsed.findings[0].filePath == "/Users/jack/Samples/archive:2026/eicar.com", "path with colon")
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

    let arguments = options.clamscanArguments(target: URL(fileURLWithPath: "/Users/jack/Downloads"))

    expect(arguments.contains("--stdout"), "stdout argument")
    expect(arguments.contains("--infected"), "infected-only output")
    expect(arguments.contains("--bell=no"), "no bell")
    expect(arguments.contains("--recursive=yes"), "recursive argument")
    expect(arguments.contains("--database=/opt/homebrew/var/lib/clamav"), "database argument")
    expect(arguments.last == "/Users/jack/Downloads", "target is final argument")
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
    let options = YaraScanOptions(rulesPath: URL(fileURLWithPath: "/rules"), recursive: true)
    let arguments = options.arguments(target: URL(fileURLWithPath: "/samples"))

    expect(arguments == ["-r", "-m", "/rules", "/samples"], "YARA arguments")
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
    try "LocalSocket /tmp/clamd.sock\n".write(to: config, atomically: true, encoding: .utf8)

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

checkCleanSummaryParsing()
checkFindingParsingWithColons()
checkArgumentBuilder()
checkStreamingArgumentBuilder()
checkDaemonScanArguments()
checkScannedFileParsing()
checkYaraParsing()
checkYaraArguments()
checkEngineUpdatePlanCommands()
try await checkInstallCommand()
try checkDefinitionReadiness()
try await checkGeneratedFreshclamUpdateArguments()
try await checkDaemonReadiness()
try checkGeneratedDaemonConfiguration()
try await checkRestartDaemonService()

print("ClamAVCoreChecks passed")
