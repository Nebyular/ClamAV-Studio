import ClamAVCore
import SwiftUI

struct HistoryView: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        ScrollView {
            GroupBox {
                if model.reports.isEmpty {
                    EmptyStateView(
                        systemImage: "clock.arrow.circlepath",
                        title: "No Saved Scans",
                        detail: "Completed scan reports will be kept here."
                    )
                    .frame(maxWidth: .infinity, minHeight: 220)
                } else {
                    VStack(spacing: 0) {
                        ForEach(model.reports) { report in
                            HistoryRow(
                                report: report,
                                quarantinedPaths: model.quarantinedOriginalPaths,
                                quarantineAction: model.quarantine,
                                ignoreAction: model.ignoreFinding,
                                reviewAgainAction: model.reviewFindingAgain,
                                exportAction: { model.exportReport(report) }
                            )
                            if report.id != model.reports.last?.id {
                                Divider()
                            }
                        }
                    }
                }
            } label: {
                HStack {
                    FieldLabel(
                        "Scan History",
                        helpTitle: "Scan History",
                        helpMessage: "History keeps completed scan reports so you can review or ignore findings, export a report, or quarantine files after the scan has finished."
                    )
                    Spacer()
                    Button(role: .destructive) {
                        model.clearHistory()
                    } label: {
                        Label("Clear History", systemImage: "trash")
                    }
                    .controlSize(.small)
                    .disabled(!model.canClearHistory)
                    .help("Permanently remove saved scan reports. Quarantine is not affected.")
                }
            }
            .padding(24)
            .frame(maxWidth: 980, alignment: .leading)
        }
        .navigationTitle("History")
    }
}

private struct HistoryRow: View {
    var report: ScanReport
    var quarantinedPaths: Set<String>
    var quarantineAction: (ThreatFinding) -> Void
    var ignoreAction: (ThreatFinding) -> Void
    var reviewAgainAction: (ThreatFinding) -> Void
    var exportAction: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .top, spacing: 12) {
                Image(systemName: report.outcome.systemImage)
                    .foregroundStyle(outcomeColor)
                    .frame(width: 22)

                VStack(alignment: .leading, spacing: 4) {
                    Text(report.target.lastPathComponent)
                        .font(.headline)
                        .lineLimit(1)
                    Text(report.target.path)
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                        .textSelection(.enabled)
                    Text(
                        historyMetadata
                    )
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Text(historyDetail)
                        .font(.caption)
                        .foregroundStyle(report.outcome == .failed ? .red : .secondary)
                    if report.outcome == .failed {
                        Text(report.diagnosticMessage)
                            .font(.caption)
                            .foregroundStyle(.red)
                            .fixedSize(horizontal: false, vertical: true)
                            .textSelection(.enabled)
                    }
                }

                Spacer(minLength: 12)

                Button {
                    exportAction()
                } label: {
                    Label("Export", systemImage: "square.and.arrow.up")
                }
                .controlSize(.small)
                .help("Save this scan report as a text file.")
            }

            if !report.malwareFindings.isEmpty {
                FindingsList(
                    findings: report.malwareFindings,
                    quarantinedPaths: quarantinedPaths,
                    quarantineAction: quarantineAction,
                    ignoreAction: ignoreAction,
                    reviewAgainAction: reviewAgainAction
                )
                    .padding(.leading, 34)
            }

            if !report.coverageFindings.isEmpty {
                VStack(alignment: .leading, spacing: 8) {
                    Text("Coverage Alerts")
                        .font(.subheadline.weight(.semibold))
                    CoverageAlertsList(findings: report.coverageFindings)
                }
                .padding(.leading, 34)
            }
        }
        .padding(.vertical, 12)
    }

    private var historyMetadata: String {
        var parts: [String] = []
        if let source = report.source, !source.isEmpty {
            parts.append(source)
        }
        if report.backend != .yara {
            parts.append(report.profile.displayName(for: report.backend))
        }
        parts.append(report.backend.displayName)
        parts.append(report.endedAt.formatted(date: .abbreviated, time: .shortened))
        return parts.joined(separator: " - ")
    }

    private var historyDetail: String {
        let files = report.summary.scannedFiles.map { "\($0) file(s)" } ?? "File count unavailable"
        let errors = report.summary.totalErrors ?? 0
        let ignored = report.ignoredMalwareFindings.count
        let ignoredDetail = ignored > 0 ? " - \(ignored) ignored" : ""
        return "\(report.outcome.displayName) - \(files) - \(errors) error(s) - \(report.coverageFindings.count) coverage alert(s)\(ignoredDetail)"
    }

    private var outcomeColor: Color {
        switch report.outcome {
        case .noThreatsFound:
            return .green
        case .threatsFound, .incomplete:
            return .orange
        case .failed:
            return .red
        }
    }
}
