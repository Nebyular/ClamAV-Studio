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
                        Text("\(counted(pendingFindings.count, "file")) to decide on")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                        Spacer()
                        Button {
                            quarantineAllAction(pendingFindings)
                        } label: {
                            Text("Quarantine All…")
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
                title: "No threats found",
                detail: "This scan didn't find anything."
            )
        case .incomplete:
            EmptyStateView(
                systemImage: "exclamationmark.shield",
                title: "No threats in the files we could check",
                detail: "Some files couldn't be checked, so this isn't a full all-clear."
            )
        case .failed:
            EmptyStateView(
                systemImage: "xmark.shield",
                title: "No result",
                detail: "The scan didn't run, so nothing was checked."
            )
        case .cancelled:
            EmptyStateView(
                systemImage: "stop.circle",
                title: "Nothing found before it stopped",
                detail: "The scan was stopped early, so some files weren't checked."
            )
        }
    }
}

struct CoverageAlertsList: View {
    var findings: [ThreatFinding]
    /// Leaves out the scanner's own name for the problem.
    var friendly = false
    /// Files over the size limit are listed without a warning colour.
    var quietLargeFiles = false

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            ForEach(findings) { finding in
                HStack(alignment: .top, spacing: 12) {
                    let isQuiet = quietLargeFiles && finding.isOverSizeLimit
                    Image(systemName: isQuiet ? "doc" : finding.effectiveKind == .encrypted ? "lock.fill" : "exclamationmark.triangle.fill")
                        .foregroundStyle(isQuiet ? Color.secondary : Color.orange)
                        .frame(width: 22)

                    VStack(alignment: .leading, spacing: 5) {
                        Text(coverageTitle(for: finding))
                            .font(.headline)
                        if !friendly {
                            Text(finding.signature)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                                .textSelection(.enabled)
                        }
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
            return "Encrypted, so it couldn't be fully checked"
        case .scanLimit:
            return "Too large to check fully"
        case .malware, .allowed:
            return "Threat"
        }
    }
}

private struct FindingRow: View {
    @EnvironmentObject private var model: AppModel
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
                HStack(spacing: 6) {
                    Text(ThreatExplanation(signature: finding.signature).title)
                        .font(.headline)
                        .lineLimit(1)
                    // A quarantined file can be looked up on the Quarantine page.
                    ThreatInfoButton(signature: finding.signature, lookUp: isQuarantined ? nil : {
                        model.lookUpOnVirusTotal(finding)
                    })
                }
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
                if !isQuarantined, let ignoredAt = finding.ignoredAt {
                    Text("Ignored \(ignoredAt.formatted(date: .abbreviated, time: .shortened)). The file is still there.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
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
                            Text("Undo Ignore")
                        }
                        .controlSize(.small)
                        .help("Put this back on the list of threats to decide on")
                    } else if let ignoreAction {
                        Button {
                            ignoreAction(finding)
                        } label: {
                            Text("Ignore…")
                        }
                        .controlSize(.small)
                        .help("Leave the file where it is, once or always")
                    }

                    if let quarantineAction {
                        Button {
                            quarantineAction(finding)
                        } label: {
                            Text("Quarantine…")
                        }
                        .controlSize(.small)
                        .help("Move the file somewhere it can't run")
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
        return finding.isIgnored ? .secondary : .red
    }
}
