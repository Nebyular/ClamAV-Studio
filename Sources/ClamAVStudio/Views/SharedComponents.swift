import ClamAVCore
import SwiftUI

// MARK: - Shared styling

extension ScanOutcome {
    var tint: Color {
        switch self {
        case .noThreatsFound: return .green
        case .threatsFound: return .red
        case .incomplete: return .orange
        case .failed: return .red
        case .cancelled: return .secondary
        }
    }

    /// Headline for a finished scan.
    var headline: String {
        switch self {
        case .noThreatsFound: return "No threats found"
        case .threatsFound: return "Threats found"
        case .incomplete: return "No threats in the files we could check"
        case .failed: return "The scan couldn't run"
        case .cancelled: return "The scan was stopped"
        }
    }
}

extension ScanBackend {
    var systemImage: String {
        switch self {
        case .engine: return "bolt.shield"
        case .clamscan: return "checkmark.shield"
        case .clamdscan: return "server.rack"
        case .yara: return "doc.badge.gearshape"
        }
    }
}

extension ScanPreset {
    var systemImage: String {
        switch self {
        case .quick: return "hare"
        case .full: return "internaldrive"
        case .custom: return "folder"
        }
    }
}

struct PanelBackground: ViewModifier {
    var padding: CGFloat = 14

    func body(content: Content) -> some View {
        content
            .padding(padding)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(.quaternary.opacity(0.45), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
    }
}

extension View {
    func panelBackground(padding: CGFloat = 14) -> some View {
        modifier(PanelBackground(padding: padding))
    }
}

// MARK: - Scan buttons

/// Quick Scan, Scan Folder… and Full Scan, on Home.
struct ScanPresetButtons: View {
    @EnvironmentObject private var model: AppModel
    var layout: Axis = .horizontal

    var body: some View {
        let stack = layout == .horizontal
            ? AnyLayout(HStackLayout(spacing: 12))
            : AnyLayout(VStackLayout(alignment: .leading, spacing: 10))
        stack {
            PresetButton(
                title: "Quick Scan",
                detail: "Where malware usually lands",
                systemImage: ScanPreset.quick.systemImage,
                prominent: true
            ) {
                model.startQuickScan()
            }
            PresetButton(
                title: "Scan Folder…",
                detail: "Pick files or folders",
                systemImage: "folder.badge.questionmark",
                prominent: false
            ) {
                model.chooseAndScanItems()
            }
            PresetButton(
                title: "Full Scan",
                detail: "Home folder, apps and shared folders",
                systemImage: ScanPreset.full.systemImage,
                prominent: false
            ) {
                model.startFullScan()
            }
        }
        // Equal heights even when one description wraps.
        .fixedSize(horizontal: false, vertical: true)
        .disabled(!model.canStartQuickScan)
        .help(model.canStartQuickScan ? "" : (model.startBlockedReason(for: model.presetBackend(), needsTarget: false) ?? ""))
    }
}

private struct PresetButton: View {
    var title: String
    var detail: String
    var systemImage: String
    var prominent: Bool
    var action: () -> Void

    var body: some View {
        Button(action: action) {
            HStack(spacing: 12) {
                Image(systemName: systemImage)
                    .font(.title2)
                    .frame(width: 30)
                VStack(alignment: .leading, spacing: 2) {
                    Text(title)
                        .font(.headline)
                    Text(detail)
                        .font(.caption)
                        .foregroundStyle(prominent ? Color.white.opacity(0.85) : Color.secondary)
                        .lineLimit(2)
                        .multilineTextAlignment(.leading)
                }
                Spacer(minLength: 0)
            }
            .padding(.vertical, 10)
            .padding(.horizontal, 12)
            .frame(maxWidth: .infinity, minHeight: 64, maxHeight: .infinity, alignment: .leading)
        }
        .buttonStyle(PresetButtonStyle(prominent: prominent))
        .accessibilityLabel(title)
        .accessibilityHint(detail)
    }
}

/// The system bezel has a fixed height and crops two-line labels, so this draws its own.
private struct PresetButtonStyle: ButtonStyle {
    var prominent: Bool
    @Environment(\.isEnabled) private var isEnabled

    func makeBody(configuration: Configuration) -> some View {
        let shape = RoundedRectangle(cornerRadius: 10, style: .continuous)
        configuration.label
            .foregroundStyle(prominent ? Color.white : Color.primary)
            .background(prominent ? Color.accentColor : Color(nsColor: .controlBackgroundColor), in: shape)
            .overlay(shape.strokeBorder(Color.primary.opacity(prominent ? 0 : 0.12)))
            .brightness(configuration.isPressed ? -0.08 : 0)
            .opacity(isEnabled ? 1 : 0.5)
            .contentShape(shape)
    }
}

// MARK: - Live progress

/// The one place a running scan is shown. Always at the top of the page, so
/// pressing Scan never looks like nothing happened.
struct ScanProgressCard: View {
    @EnvironmentObject private var model: AppModel
    var liveScan: LiveScanState
    var showsTranscript = false

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(alignment: .firstTextBaseline) {
                Label {
                    Text(liveScan.isCancelling ? "Stopping…" : (liveScan.preset.map { $0 != .custom } == true ? "Running \(liveScan.title)" : "Scanning \(liveScan.title)"))
                        .font(.title3.weight(.semibold))
                } icon: {
                    Image(systemName: liveScan.backend.systemImage)
                        .foregroundStyle(.tint)
                }
                Spacer()
                Button(role: .cancel) {
                    model.cancelScan()
                } label: {
                    Label("Stop", systemImage: "stop.fill")
                }
                .keyboardShortcut(".", modifiers: [.command])
                .disabled(liveScan.isCancelling)
            }

            if let fraction = liveScan.fractionComplete {
                ProgressView(value: fraction)
                    .accessibilityLabel("Scan progress")
                    .accessibilityValue("\(Int(fraction * 100)) percent")
            } else {
                ProgressView()
                    .progressViewStyle(.linear)
                    .accessibilityLabel("Scan in progress")
            }

            TimelineView(.periodic(from: liveScan.startedAt, by: 1)) { _ in
                HStack(spacing: 16) {
                    Text(liveScan.progressText)
                    if !liveScan.findings.isEmpty {
                        Label("\(liveScan.findings.filter { $0.effectiveKind == .malware }.count) found", systemImage: "exclamationmark.shield.fill")
                            .foregroundStyle(.red)
                    }
                    Spacer()
                    if let remaining = liveScan.remainingText {
                        Text(remaining)
                    }
                    Text(Duration.seconds(liveScan.elapsedSeconds).formatted(.time(pattern: .minuteSecond)))
                        .monospacedDigit()
                }
                .font(.subheadline)
                .foregroundStyle(.secondary)
            }

            if let status = liveScan.statusMessage {
                Text(status)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            } else if let current = liveScan.currentFile {
                Text(current)
                    .font(.caption.monospaced())
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
            }

            if showsTranscript, !liveScan.transcriptLines.isEmpty {
                ScrollView {
                    Text(liveScan.transcriptLines.suffix(80).joined(separator: "\n"))
                        .font(.caption.monospaced())
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .textSelection(.enabled)
                }
                .frame(maxHeight: 120)
            }
        }
        .panelBackground(padding: 16)
    }
}

// MARK: - Results

/// Headline for a finished scan, built from counts rather than raw output.
struct ScanResultHeader: View {
    var report: ScanReport

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: report.outcome.systemImage)
                .font(.title)
                .foregroundStyle(report.outcome.tint)
                .frame(width: 34)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 4) {
                Text(report.outcome.headline)
                    .font(.title3.weight(.semibold))
                Text("\(report.displayTitle) · \(report.endedAt.formatted(date: .abbreviated, time: .shortened))")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                Text(report.outcome == .failed ? report.failureReason : report.resultSummaryText)
                    .font(.subheadline)
                    .foregroundStyle(report.outcome == .failed ? Color.red : Color.primary)
                    .fixedSize(horizontal: false, vertical: true)
                    .textSelection(.enabled)
            }
            Spacer(minLength: 0)
        }
        .accessibilityElement(children: .combine)
    }
}

/// What a scan skipped or could not read, explained.
struct CoverageSummaryView: View {
    var report: ScanReport
    var friendly: Bool
    @State private var showsUnreadable = false

    var body: some View {
        let coverage = report.coverage
        let unreadable = coverage?.unreadable ?? []
        let notes = coverageNotes
        if !notes.isEmpty || !unreadable.isEmpty || !report.coverageFindings.isEmpty {
            VStack(alignment: .leading, spacing: 8) {
                ForEach(notes, id: \.self) { note in
                    Label(note, systemImage: "info.circle")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
                if !unreadable.isEmpty {
                    DisclosureGroup(isExpanded: $showsUnreadable) {
                        VStack(alignment: .leading, spacing: 4) {
                            ForEach(unreadable.prefix(50), id: \.path) { item in
                                HStack(alignment: .firstTextBaseline) {
                                    Text(item.path)
                                        .font(.caption.monospaced())
                                        .lineLimit(1)
                                        .truncationMode(.middle)
                                        .textSelection(.enabled)
                                    Spacer()
                                    Text(item.message ?? item.reason.displayText)
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                        .lineLimit(1)
                                }
                            }
                            if skippedCount > 50 {
                                Text("…and \((skippedCount - 50).formatted()) more")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            if unreadable.contains(where: { $0.reason == .permission || $0.reason == .protectedByMacOS }) {
                                Button("Open Full Disk Access Settings") {
                                    NSWorkspace.shared.open(URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles")!)
                                }
                                .controlSize(.small)
                                .padding(.top, 4)
                            }
                        }
                        .padding(.top, 4)
                    } label: {
                        Label(
                            report.readProblemCount > 0
                                ? "\(counted(report.readProblemCount, "item")) couldn't be read"
                                : "Show skipped items",
                            systemImage: report.readProblemCount > 0 ? "exclamationmark.triangle" : "lock"
                        )
                        .foregroundStyle(report.readProblemCount > 0 ? Color.orange : Color.secondary)
                    }
                }
                if !report.coverageFindings.isEmpty {
                    CoverageAlertsList(
                        findings: report.coverageFindings,
                        friendly: friendly,
                        quietLargeFiles: !report.largeFilesNeedAttention
                    )
                    if report.coverageFindings.contains(where: { $0.effectiveKind == .scanLimit }) {
                        LargeFilesInfoButton(title: "About Large Files…", showsPicker: true)
                    }
                }
            }
        }
    }

    private var skippedCount: Int {
        (report.coverage?.unreadableCount ?? 0) + (report.coverage?.protectedByMacOSCount ?? 0)
    }

    private var coverageNotes: [String] {
        guard let coverage = report.coverage else { return [] }
        var notes: [String] = []
        if coverage.deniedCount > 0 {
            notes.append("Skipped \(counted(coverage.deniedCount, "item")) that macOS didn't let the scan read. Full Disk Access lets scans include more of them.")
        }
        if coverage.goneCount > 0 {
            notes.append("Skipped \(counted(coverage.goneCount, "item")) deleted or moved before the scan got there.")
        }
        if coverage.cloudOnlySkipped > 0 {
            notes.append("Skipped \(counted(coverage.cloudOnlySkipped, "file")) stored only in the cloud.")
        }
        if !friendly {
            if coverage.excludedItems > 0 {
                notes.append("Skipped \(counted(coverage.excludedItems, "item")) on your exclusions list.")
            }
            if coverage.lowRiskFilesSkipped > 0 {
                notes.append("Quick Scan skipped \(counted(coverage.lowRiskFilesSkipped, "low-risk file")).")
            }
            if coverage.otherVolumesSkipped > 0 {
                notes.append("Skipped \(counted(coverage.otherVolumesSkipped, "folder")) on other drives.")
            }
        }
        return notes
    }
}
