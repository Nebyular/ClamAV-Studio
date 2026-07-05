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
                                exportAction: { model.exportReport(report) }
                            )
                            if report.id != model.reports.last?.id {
                                Divider()
                            }
                        }
                    }
                }
            } label: {
                FieldLabel(
                    "Scan History",
                    helpTitle: "Scan History",
                    helpMessage: "History keeps completed scan reports so you can review findings, export a report, or quarantine files after the scan has finished."
                )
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
    var exportAction: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .top, spacing: 12) {
                Image(systemName: report.foundThreats ? "exclamationmark.shield.fill" : "checkmark.shield.fill")
                    .foregroundStyle(report.foundThreats ? .orange : .green)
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
                    Text("\(report.profile.displayName) · \(report.backend.displayName) · \(report.endedAt.formatted(date: .abbreviated, time: .shortened))")
                        .font(.caption)
                        .foregroundStyle(.secondary)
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

            if !report.findings.isEmpty {
                FindingsList(
                    findings: report.findings,
                    quarantinedPaths: quarantinedPaths,
                    quarantineAction: quarantineAction
                )
                    .padding(.leading, 34)
            }
        }
        .padding(.vertical, 12)
    }
}
