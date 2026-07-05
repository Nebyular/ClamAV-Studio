import ClamAVCore
import SwiftUI

struct OverviewView: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                StatusHeader()

                SetupAssistantPanel(compact: true)

                HStack(spacing: 14) {
                    MetricView(
                        title: "Scanner",
                        value: model.selectedScanExecutable == nil ? "Missing" : model.effectiveBackend.displayName,
                        systemImage: model.installation.canScan ? "checkmark.circle" : "exclamationmark.triangle"
                    )

                    MetricView(
                        title: "Definitions",
                        value: model.installation.signatureDatabase?.lastPathComponent ?? "Not found",
                        systemImage: "externaldrive"
                    )

                    MetricView(
                        title: "Load",
                        value: model.systemMetrics.loadAverage.formatted(.number.precision(.fractionLength(2))),
                        systemImage: "speedometer"
                    )
                }

                HStack(spacing: 14) {
                    MetricView(
                        title: "Memory",
                        value: model.systemMetrics.physicalMemoryGB.formatted(.number.precision(.fractionLength(1))) + " GB",
                        systemImage: "memorychip"
                    )

                    MetricView(
                        title: "Disk free",
                        value: model.systemMetrics.diskFreeGB.formatted(.number.precision(.fractionLength(1))) + " GB",
                        systemImage: "internaldrive"
                    )

                    MetricView(
                        title: "History",
                        value: "\(model.reports.count) scan(s)",
                        systemImage: "clock.arrow.circlepath"
                    )
                }

                GroupBox {
                    VStack(alignment: .leading, spacing: 12) {
                        StatusRow(
                            title: "Engine",
                            value: model.installation.versionDescription ?? "Not detected",
                            systemImage: "cpu"
                        )
                        StatusRow(
                            title: "Scanner path",
                            value: model.installation.scanner?.path ?? "Not set",
                            systemImage: "terminal"
                        )
                        StatusRow(
                            title: "Daemon scanner",
                            value: model.installation.daemonScanner?.path ?? "Not set",
                            systemImage: "bolt.horizontal"
                        )
                        StatusRow(
                            title: "Updater",
                            value: model.installation.updater?.path ?? "Not set",
                            systemImage: "arrow.triangle.2.circlepath"
                        )
                        StatusRow(
                            title: "Signature database",
                            value: model.installation.signatureDatabase?.path ?? "Not set",
                            systemImage: "tray.full"
                        )
                    }
                    .padding(.vertical, 4)
                } label: {
                    FieldLabel(
                        "System Status",
                        helpTitle: "System Status",
                        helpMessage: "This shows what ClamAV Studio detected on this Mac. Paths are shown for troubleshooting; normal scanning does not require editing them."
                    )
                }

                GroupBox {
                    FindingsList(
                        findings: model.latestFindings,
                        quarantinedPaths: model.quarantinedOriginalPaths,
                        quarantineAction: model.quarantine
                    )
                        .frame(minHeight: 112)
                } label: {
                    FieldLabel(
                        "Latest Findings",
                        helpTitle: "Latest Findings",
                        helpMessage: "Findings are files ClamAV reported as suspicious or malicious. Review them before quarantining or deleting."
                    )
                }
            }
            .padding(24)
            .frame(maxWidth: 980, alignment: .leading)
        }
        .navigationTitle("Overview")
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
        if model.latestReport?.foundThreats == true {
            return .orange
        }

        if model.selectedBackend == .clamdscan && !model.daemonReadiness.canScan {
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
            let findings = latest.findings.count
            return findings == 0 ? "Latest scan completed with no findings." : "Latest scan reported \(findings) finding(s)."
        }

        return model.installation.canScan ? "ClamAV is available for local scans." : "Set a scanner path or install ClamAV to begin."
    }
}

private struct MetricView: View {
    var title: String
    var value: String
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
                .lineLimit(1)
                .truncationMode(.middle)
                .textSelection(.enabled)

            Spacer(minLength: 0)
        }
    }
}
