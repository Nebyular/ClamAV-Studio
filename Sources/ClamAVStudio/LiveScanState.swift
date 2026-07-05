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

    mutating func appendTranscriptLine(_ line: String) {
        transcriptLines.append(line)
        transcriptLines = Array(transcriptLines.suffix(400))
    }

    mutating func addFinding(_ finding: ThreatFinding) {
        guard findings.contains(where: { $0.rawLine == finding.rawLine }) == false else { return }
        findings.append(finding)
    }
}
