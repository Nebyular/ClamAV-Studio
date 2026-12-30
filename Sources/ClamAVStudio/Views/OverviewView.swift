import ClamAVCore
import SwiftUI

struct OverviewView: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                if let liveScan = model.liveScan {
                    ScanProgressCard(liveScan: liveScan)
                } else {
                    StatusHeader()
                }

                ScanPresetButtons()

                if model.setupNeedsAttention {
                    SetupAssistantPanel(compact: true)
                }

                LazyVGrid(
                    columns: [GridItem(.adaptive(minimum: 150), spacing: 14)],
                    spacing: 14
                ) {
                    MetricView(
                        title: "Definitions",
                        value: model.definitionFreshness.displayName,
                        detail: model.definitionLastUpdatedText,
                        systemImage: model.definitionFreshness == .stale ? "exclamationmark.triangle" : "externaldrive"
                    )

                    MetricView(
                        title: "Last Scan",
                        value: model.latestReport?.outcome.displayName ?? "Not scanned yet",
                        detail: model.latestReport?.endedAt.formatted(date: .abbreviated, time: .shortened) ?? "Choose a target to begin",
                        systemImage: model.latestReport?.outcome.systemImage ?? "shield"
                    )

                    MetricView(
                        title: "Next Scan",
                        value: model.nextScheduledScan?.formatted(date: .abbreviated, time: .shortened) ?? "Not scheduled",
                        detail: model.nextScheduledScan == nil ? "Add one in Automation" : "Background and in-app schedules",
                        systemImage: "calendar.badge.clock"
                    )

                    MetricView(
                        title: "Quarantine",
                        value: model.quarantineItems.isEmpty ? "Empty" : "\(model.quarantineItems.count) item(s)",
                        detail: model.quarantineItems.isEmpty ? "Nothing waiting" : "Kept where they can't run",
                        systemImage: "shippingbox"
                    )
                }

                GroupBox {
                    VStack(alignment: .leading, spacing: 12) {
                        StatusRow(
                            title: "Scan engine",
                            value: "\(model.resolvedBackend(model.effectiveBackend).displayName) · \(model.resolvedBackend(model.effectiveBackend).plainLanguageDetail)",
                            systemImage: model.resolvedBackend(model.effectiveBackend).systemImage
                        )
                        StatusRow(
                            title: "Definitions",
                            value: "\(model.definitionReadiness.statusMessage). Last updated \(model.definitionLastUpdatedText).",
                            systemImage: "externaldrive"
                        )
                        StatusRow(
                            title: "Last coverage",
                            value: latestCoverageDetail,
                            systemImage: "doc.text.magnifyingglass"
                        )
                        StatusRow(
                            title: "Protected files",
                            value: model.fullDiskAccessState.displayName,
                            systemImage: "lock.shield"
                        )
                        StatusRow(
                            title: "Folder Watch",
                            value: model.folderWatchStatus,
                            systemImage: "eye"
                        )
                        StatusRow(
                            title: "New downloads",
                            value: model.downloadsGuardStatus,
                            systemImage: "arrow.down.circle"
                        )
                    }
                    .padding(.vertical, 4)
                } label: {
                    FieldLabel(
                        "Protection Details",
                        helpTitle: "Protection Details",
                        helpMessage: "This is the practical security state of ClamAV Studio: the selected scanner, definition age, latest scan coverage, protected-file access, and Folder Watch."
                    )
                }

                GroupBox {
                    if let report = model.latestReport {
                        VStack(alignment: .leading, spacing: 12) {
                            FindingsList(
                                findings: report.malwareFindings,
                                outcome: report.outcome,
                                quarantinedPaths: model.quarantinedOriginalPaths,
                                quarantineAction: model.quarantine,
                                ignoreAction: model.ignoreFinding,
                                reviewAgainAction: model.reviewFindingAgain,
                                quarantineAllAction: model.quarantineAll
                            )
                            CoverageSummaryView(report: report, friendly: false)
                        }
                    } else {
                        EmptyStateView(
                            systemImage: "doc.text.magnifyingglass",
                            title: "No Scan Results",
                            detail: "Choose a target and run a scan to see findings here."
                        )
                        .frame(maxWidth: .infinity, minHeight: 112)
                    }
                } label: {
                    FieldLabel(
                        "Latest Findings",
                        helpTitle: "Latest Findings",
                        helpMessage: "Malware findings can be quarantined or marked as ignored for this saved result. Ignoring leaves the file in place and does not stop future scans from detecting it."
                    )
                }
            }
            .padding(24)
            .frame(maxWidth: 980, alignment: .leading)
        }
        .navigationTitle("Home")
    }

    private var latestCoverageDetail: String {
        guard let report = model.latestReport else {
            return "No completed scan yet."
        }
        return report.resultSummaryText
    }
}

private struct StatusHeader: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        HStack(alignment: .center, spacing: 18) {
            Image(systemName: model.statusSymbol)
                .font(.system(size: 44, weight: .semibold))
                .symbolRenderingMode(.hierarchical)
                .foregroundStyle(statusColor)
                .frame(width: 56, height: 56)

            VStack(alignment: .leading, spacing: 6) {
                Text(model.statusTitle)
                    .font(.largeTitle.weight(.semibold))
                    .lineLimit(1)
                    .minimumScaleFactor(0.75)

                Text(statusDetail)
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
                    .fixedSize(horizontal: false, vertical: true)
            }

            Spacer(minLength: 16)

            if model.workState.isBusy {
                ProgressView()
                    .controlSize(.large)
            }
        }
        .padding(18)
        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
    }

    private var statusColor: Color {
        if case .failed = model.workState {
            return .red
        }

        if model.latestReport?.outcome == .threatsFound {
            return .orange
        }

        if model.latestReport?.outcome == .incomplete || model.latestReport?.outcome == .failed {
            return .orange
        }

        if model.selectedBackend == .clamdscan && !model.daemonReadiness.canScan {
            return .orange
        }

        if model.definitionFreshness == .stale {
            return .orange
        }

        if model.installation.canScan {
            return .green
        }

        return .secondary
    }

    private var statusDetail: String {
        if model.workState.isBusy {
            return "Current operation is running."
        }

        if model.selectedBackend == .clamdscan && !model.daemonReadiness.canScan {
            return model.daemonReadiness.statusMessage
        }

        if let latest = model.latestReport {
            switch latest.outcome {
            case .noThreatsFound:
                return "The latest scan found no threats and reported no coverage errors."
            case .threatsFound:
                let ignored = latest.ignoredMalwareFindings.count
                if ignored == latest.malwareFindings.count, ignored > 0 {
                    if ignored == 1 {
                        return "The finding was marked ignored. The file remains in place and can be detected again."
                    }
                    return "All \(ignored) findings were marked ignored. The files remain in place and can be detected again."
                }
                if ignored > 0 {
                    let findingCount = latest.malwareFindings.count
                    let findingNoun = findingCount == 1 ? "finding" : "findings"
                    let unreviewed = latest.unreviewedMalwareFindings.count
                    let reviewVerb = unreviewed == 1 ? "needs" : "need"
                    return "The latest scan reported \(findingCount) malware \(findingNoun); \(ignored) ignored and \(unreviewed) still \(reviewVerb) review."
                }
                return "The latest scan reported \(latest.malwareFindings.count) malware finding(s). Review them before taking action."
            case .incomplete:
                return "No threats in the files checked: \(latest.resultSummaryText)."
            case .failed:
                return "The latest scan could not run: \(latest.failureReason)"
            case .cancelled:
                return "The latest scan was stopped early: \(latest.resultSummaryText)."
            }
        }

        return model.installation.canScan ? "ClamAV is available for local scans." : "Set a scanner path or install ClamAV to begin."
    }
}

private struct MetricView: View {
    var title: String
    var value: String
    var detail: String
    var systemImage: String

    var body: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 10) {
                Label(title, systemImage: systemImage)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                Text(value)
                    .font(.headline)
                    .lineLimit(2)
                    .minimumScaleFactor(0.8)
                Text(detail)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.vertical, 2)
        }
    }
}

private struct StatusRow: View {
    var title: String
    var value: String
    var systemImage: String

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: systemImage)
                .foregroundStyle(.secondary)
                .frame(width: 22)

            Text(title)
                .frame(width: 140, alignment: .leading)
                .foregroundStyle(.secondary)

            Text(value)
                .lineLimit(2)
                .fixedSize(horizontal: false, vertical: true)
                .textSelection(.enabled)

            Spacer(minLength: 0)
        }
    }
}
