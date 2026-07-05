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
        let output = value(after: "--output", in: arguments)

        let service = ClamAVService()
        let installation = await service.detectInstallation(
            scannerOverride: scannerPath.map(URL.init(fileURLWithPath:)),
            daemonScannerOverride: scannerPath.map(URL.init(fileURLWithPath:)),
            updaterOverride: nil,
            yaraOverride: scannerPath.map(URL.init(fileURLWithPath:)),
            databaseOverride: databasePath.map(URL.init(fileURLWithPath:))
        )

        do {
            let report: ScanReport
            if backend == .yara {
                guard let scanner = scannerPath.map(URL.init(fileURLWithPath:)) ?? installation.yara else {
                    throw ClamAVError.scannerUnavailable
                }
                guard let yaraRules else {
                    throw ClamAVError.commandFailed("Missing --yara-rules")
                }
                report = try await service.scanYara(
                    target: URL(fileURLWithPath: target),
                    options: YaraScanOptions(rulesPath: URL(fileURLWithPath: yaraRules), recursive: recursive),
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
                    target: URL(fileURLWithPath: target),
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

            if let output {
                try save(report: report, to: URL(fileURLWithPath: output))
            }

            exit(report.completedSuccessfully ? 0 : Int32(report.terminationStatus))
        } catch {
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

    private static func save(report: ScanReport, to output: URL) throws {
        let fileManager = FileManager.default
        try fileManager.createDirectory(
            at: output.deletingLastPathComponent(),
            withIntermediateDirectories: true
        )

        var reports: [ScanReport] = []
        if let data = try? Data(contentsOf: output) {
            let decoder = JSONDecoder()
            decoder.dateDecodingStrategy = .iso8601
            reports = (try? decoder.decode([ScanReport].self, from: data)) ?? []
        }

        reports.insert(report, at: 0)
        reports = Array(reports.prefix(100))

        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        try encoder.encode(reports).write(to: output, options: .atomic)
    }
}
