import ClamAVCore
import Foundation

struct LiveScanState: Equatable {
    var target: URL
    var profile: ScanProfile
    var backend: ScanBackend
    var startedAt: Date
    var currentFile: String?
    var scannedFileCount: Int
    var estimatedFileCount: Int?
    var statusMessage: String?
    var findings: [ThreatFinding]
    var summary: ScanSummary
    var transcriptLines: [String]
    var isCancelling: Bool
    var preset: ScanPreset?
    var targets: [URL] = []
    var progress = ScanProgressSnapshot()
    var priority: EnginePriority = .interactive

    init(target: URL, profile: ScanProfile, backend: ScanBackend, startedAt: Date = Date()) {
        self.target = target
        self.profile = profile
        self.backend = backend
        self.startedAt = startedAt
        currentFile = nil
        scannedFileCount = 0
        estimatedFileCount = nil
        statusMessage = nil
        findings = []
        summary = ScanSummary()
        transcriptLines = []
        isCancelling = false
    }

    var elapsedSeconds: TimeInterval {
        Date().timeIntervalSince(startedAt)
    }

    /// e.g. "Quick Scan", "Downloads", "Downloads and 2 more".
    var title: String {
        if let preset, preset != .custom {
            return preset.displayName
        }
        let names = (targets.isEmpty ? [target] : targets).map(\.lastPathComponent)
        return names.count > 1 ? "\(names[0]) and \(names.count - 1) more" : (names.first ?? target.lastPathComponent)
    }

    var fractionComplete: Double? {
        progress.fractionComplete
    }

    /// "1,204 of 2,952 files" once the total is known.
    var progressText: String {
        let scanned = progress.filesScanned.formatted()
        if progress.discoveryFinished {
            return "\(scanned) of \(progress.filesDiscovered.formatted()) files"
        }
        if progress.filesDiscovered > 0 {
            return "\(scanned) checked, \(progress.filesDiscovered.formatted()) files found so far"
        }
        return scannedFileCount > 0 ? "\(counted(scannedFileCount, "file")) checked" : "Getting ready…"
    }

    var remainingText: String? {
        guard let seconds = progress.estimatedSecondsRemaining(elapsed: elapsedSeconds), seconds.isFinite else { return nil }
        if seconds < 60 {
            return "Less than a minute left"
        }
        let formatter = DateComponentsFormatter()
        formatter.allowedUnits = seconds >= 3_600 ? [.hour, .minute] : [.minute]
        formatter.unitsStyle = .full
        return "About \(formatter.string(from: seconds) ?? "") left"
    }

    mutating func appendTranscriptLine(_ line: String) {
        transcriptLines.append(line)
        transcriptLines = Array(transcriptLines.suffix(400))
    }

    mutating func addFinding(_ finding: ThreatFinding) {
        guard findings.contains(where: { $0.rawLine == finding.rawLine }) == false else { return }
        findings.append(finding)
    }
}
