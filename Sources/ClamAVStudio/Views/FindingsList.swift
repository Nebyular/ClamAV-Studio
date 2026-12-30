import ClamAVCore
import SwiftUI

struct FindingsList: View {
    var findings: [ThreatFinding]
    /// The scan's outcome. Only a fully clean scan shows the green "all clear".
    var outcome: ScanOutcome = .noThreatsFound
    var quarantinedPaths: Set<String> = []
    var quarantineAction: ((ThreatFinding) -> Void)?
    var ignoreAction: ((ThreatFinding) -> Void)?
    var reviewAgainAction: ((ThreatFinding) -> Void)?
    var quarantineAllAction: (([ThreatFinding]) -> Void)?

    private var pendingFindings: [ThreatFinding] {
        findings.filter { !$0.isIgnored && !quarantinedPaths.contains($0.filePath) }
    }

    var body: some View {
        if findings.isEmpty {
            emptyState
                .frame(maxWidth: .infinity, minHeight: 112)
        } else {
            VStack(alignment: .leading, spacing: 10) {
                if let quarantineAllAction, pendingFindings.count > 1 {
                    HStack {
                        Text("\(pendingFindings.count) items need a decision")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                        Spacer()
                        Button {
                            quarantineAllAction(pendingFindings)
                        } label: {
                            Label("Quarantine All", systemImage: "shippingbox.fill")
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                    }
                    Divider()
                }
                ForEach(findings) { finding in
                    FindingRow(
                        finding: finding,
                        isQuarantined: quarantinedPaths.contains(finding.filePath),
                        quarantineAction: quarantineAction,
                        ignoreAction: ignoreAction,
                        reviewAgainAction: reviewAgainAction
                    )
                    if finding.id != findings.last?.id {
                        Divider()
                    }
                }
            }
            .padding(.vertical, 4)
        }
    }

    @ViewBuilder
    private var emptyState: some View {
        switch outcome {
        case .noThreatsFound, .threatsFound:
            EmptyStateView(
                systemImage: "checkmark.shield",
                title: "No Malware Findings",
                detail: "No malware was reported in this result."
            )
        case .incomplete:
            EmptyStateView(
                systemImage: "exclamationmark.shield",
                title: "No Malware in the Files Checked",
                detail: "Some items couldn't be checked, so this is not a complete all-clear."
            )
        case .failed:
            EmptyStateView(
                systemImage: "xmark.shield",
                title: "No Result",
                detail: "The scan did not run, so nothing was checked."
            )
        case .cancelled:
            EmptyStateView(
                systemImage: "stop.circle",
                title: "Nothing Found Before Stopping",
                detail: "The scan was stopped early, so not everything was checked."
            )
        }
    }
}

struct CoverageAlertsList: View {
    var findings: [ThreatFinding]

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            ForEach(findings) { finding in
                HStack(alignment: .top, spacing: 12) {
                    Image(systemName: finding.effectiveKind == .encrypted ? "lock.fill" : "exclamationmark.triangle.fill")
                        .foregroundStyle(.orange)
                        .frame(width: 22)

                    VStack(alignment: .leading, spacing: 5) {
                        Text(coverageTitle(for: finding))
                            .font(.headline)
                        Text(finding.signature)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .textSelection(.enabled)
                        Text(finding.filePath)
                            .font(.subheadline.monospaced())
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                            .textSelection(.enabled)
                    }

                    Spacer(minLength: 0)
                }

                if finding.id != findings.last?.id {
                    Divider()
                }
            }
        }
        .padding(.vertical, 4)
    }

    private func coverageTitle(for finding: ThreatFinding) -> String {
        switch finding.effectiveKind {
        case .encrypted:
            return "Encrypted content was not fully inspected"
        case .scanLimit:
            return "A configured scan limit was reached"
        case .malware:
            return "Malware finding"
        }
    }
}

private struct FindingRow: View {
    var finding: ThreatFinding
    var isQuarantined: Bool
    var quarantineAction: ((ThreatFinding) -> Void)?
    var ignoreAction: ((ThreatFinding) -> Void)?
    var reviewAgainAction: ((ThreatFinding) -> Void)?

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: statusSymbol)
                .foregroundStyle(statusColor)
                .frame(width: 22)

            VStack(alignment: .leading, spacing: 5) {
                Text(finding.signature)
                    .font(.headline)
                    .lineLimit(1)
                Text(finding.filePath)
                    .font(.subheadline.monospaced())
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .textSelection(.enabled)
                if isQuarantined {
                    Label("Moved to quarantine", systemImage: "shippingbox.fill")
                        .font(.caption)
                        .foregroundStyle(.green)
                } else if finding.isIgnored {
                    Label("Ignored; file left in place", systemImage: "eye.slash")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    if let ignoredAt = finding.ignoredAt {
                        Text("Marked \(ignoredAt.formatted(date: .abbreviated, time: .shortened))")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
            }

            Spacer(minLength: 0)

            if isQuarantined {
                Label("Quarantined", systemImage: "checkmark.circle.fill")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.green)
                    .controlSize(.small)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 5)
                    .background(.green.opacity(0.14), in: Capsule())
            } else {
                HStack(spacing: 8) {
                    if finding.isIgnored, let reviewAgainAction {
                        Button {
                            reviewAgainAction(finding)
                        } label: {
                            Label("Review Again", systemImage: "arrow.uturn.backward.circle")
                        }
                        .controlSize(.small)
                        .help("Mark this saved detection as needing review again.")
                    } else if let ignoreAction {
                        Button {
                            ignoreAction(finding)
                        } label: {
                            Label("Ignore", systemImage: "eye.slash")
                        }
                        .controlSize(.small)
                        .help("Acknowledge this saved result without excluding the file from future scans.")
                    }

                    if let quarantineAction {
                        Button {
                            quarantineAction(finding)
                        } label: {
                            Label("Quarantine", systemImage: "shippingbox")
                        }
                        .controlSize(.small)
                        .help("Move this detected file into ClamAV Studio quarantine.")
                    }
                }
            }
        }
    }

    private var statusSymbol: String {
        if isQuarantined {
            return "checkmark.seal.fill"
        }
        if finding.isIgnored {
            return "eye.slash.circle.fill"
        }
        return "exclamationmark.triangle.fill"
    }

    private var statusColor: Color {
        if isQuarantined {
            return .green
        }
        return finding.isIgnored ? .secondary : .orange
    }
}
