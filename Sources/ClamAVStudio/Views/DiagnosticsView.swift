import ClamAVCore
import SwiftUI

struct DiagnosticsView: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                GroupBox {
                    VStack(alignment: .leading, spacing: 12) {
                        DiagnosticRow(title: "In use", value: model.effectiveBackend.displayName, systemImage: "checkmark.circle")
                        DiagnosticRow(title: "clamscan", value: model.installation.scanner?.path ?? "Not found", systemImage: "terminal")
                        DiagnosticRow(title: "clamdscan", value: model.installation.daemonScanner?.path ?? "Not found", systemImage: "bolt.horizontal")
                        DiagnosticRow(title: "clamd", value: model.installation.daemon?.path ?? "Not found", systemImage: "server.rack")
                        if model.advancedOptionsEnabled {
                            DiagnosticRow(title: "YARA", value: model.installation.yara?.path ?? "Not found", systemImage: "doc.badge.gearshape")
                            DiagnosticRow(title: "YARA rules", value: model.yaraRulesPath.isEmpty ? "None chosen" : model.yaraRulesPath, systemImage: "doc.text")
                        }
                        DiagnosticRow(title: "freshclam", value: model.installation.updater?.path ?? "Not found", systemImage: "arrow.triangle.2.circlepath")
                        ForEach(model.packageManagers) { manager in
                            DiagnosticRow(
                                title: manager.kind.displayName,
                                value: manager.versionDescription ?? manager.executable.path,
                                systemImage: "shippingbox"
                            )
                        }
                        Button("Check Again") { model.refreshInstallation() }
                            .disabled(model.workState.isBusy)
                    }
                    .padding(.vertical, 4)
                } label: {
                    Text("ClamAV tools")
                }

                GroupBox {
                    VStack(alignment: .leading, spacing: 12) {
                        DiagnosticRow(
                            title: "Status",
                            value: model.daemonReadiness.canScan ? "Ready" : "Not set up",
                            detail: model.daemonReadiness.statusMessage,
                            systemImage: model.daemonReadiness.canScan ? "checkmark.seal" : "exclamationmark.triangle"
                        )
                        DiagnosticRow(
                            title: "clamd.conf",
                            value: model.daemonReadiness.configurationState.displayName,
                            detail: model.daemonReadiness.configurationPath?.path,
                            systemImage: "doc.text"
                        )
                        if let limits = model.daemonReadiness.scanLimits {
                            DiagnosticRow(
                                title: "Scan limits",
                                value: limits.summary,
                                systemImage: "gauge.medium"
                            )
                        }
                        if let sampleConfigurationPath = model.daemonReadiness.sampleConfigurationPath {
                            DiagnosticRow(
                                title: "Sample file",
                                value: sampleConfigurationPath.path,
                                systemImage: "doc.on.doc"
                            )
                        }
                        if !model.daemonReadiness.diagnosticOutput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                            DiagnosticRow(
                                title: "Last check",
                                value: model.daemonReadiness.diagnosticOutput.trimmingCharacters(in: .whitespacesAndNewlines),
                                systemImage: "waveform.path.ecg"
                            )
                        }
                        if !model.daemonSetupTranscript.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                            DiagnosticRow(
                                title: "Setup output",
                                value: model.daemonSetupTranscript.trimmingCharacters(in: .whitespacesAndNewlines),
                                systemImage: "wrench.and.screwdriver"
                            )
                        }
                    }
                    .padding(.vertical, 4)
                } label: {
                    Text("ClamAV Daemon")
                }

                GroupBox {
                    VStack(alignment: .leading, spacing: 12) {
                        DiagnosticRow(
                            title: "freshclam.conf",
                            value: model.definitionReadiness.configurationState.displayName,
                            detail: model.definitionReadiness.configurationPath?.path,
                            systemImage: "doc.text"
                        )
                        DiagnosticRow(
                            title: "Database",
                            value: model.definitionReadiness.databaseState.displayName,
                            detail: model.definitionReadiness.databaseDirectory?.path,
                            systemImage: "externaldrive"
                        )
                        DiagnosticRow(
                            title: "Age",
                            value: model.definitionFreshness.displayName,
                            detail: model.definitionLastUpdatedText,
                            systemImage: "clock"
                        )
                        DiagnosticRow(
                            title: "Signatures",
                            value: model.definitionReadiness.signatureFiles.isEmpty ? "None" : model.definitionReadiness.signatureFiles.joined(separator: ", "),
                            systemImage: "checkmark.shield"
                        )
                        if let certsDirectory = model.definitionReadiness.certsDirectory {
                            DiagnosticRow(title: "Certificates", value: certsDirectory.path, systemImage: "checkmark.seal")
                        }
                    }
                    .padding(.vertical, 4)
                } label: {
                    Text("Definitions")
                }

                GroupBox {
                    VStack(alignment: .leading, spacing: 12) {
                        DiagnosticRow(
                            title: "Load",
                            value: model.systemMetrics.loadAverage.formatted(.number.precision(.fractionLength(2))),
                            systemImage: "gauge.medium"
                        )
                        DiagnosticRow(
                            title: "Memory",
                            value: "\(model.systemMetrics.physicalMemoryGB.formatted(.number.precision(.fractionLength(1)))) GB",
                            systemImage: "memorychip"
                        )
                        DiagnosticRow(
                            title: "Disk free",
                            value: "\(model.systemMetrics.diskFreeGB.formatted(.number.precision(.fractionLength(1)))) GB",
                            detail: "\(model.systemMetrics.diskTotalGB.formatted(.number.precision(.fractionLength(1)))) GB total",
                            systemImage: "internaldrive"
                        )
                        DiagnosticRow(
                            title: "Uptime",
                            value: "\(model.systemMetrics.uptimeHours.formatted(.number.precision(.fractionLength(1)))) hours",
                            systemImage: "clock"
                        )
                    }
                    .padding(.vertical, 4)
                } label: {
                    Text("This Mac")
                }

                GroupBox {
                    VStack(alignment: .leading, spacing: 12) {
                        DiagnosticRow(title: "History", value: counted(model.reports.count, "scan"), systemImage: "clock.arrow.circlepath")
                        DiagnosticRow(title: "Quarantine", value: counted(model.quarantineItems.count, "file"), systemImage: "shippingbox")

                        HStack {
                            Button {
                                model.exportDiagnostics()
                            } label: {
                                Text("Export Report…")
                            }
                            .help("Save a report you can attach to a bug report. It includes file paths and recent activity.")

                            Button {
                                model.revealSupportDirectory()
                            } label: {
                                Text("Show in Finder")
                            }
                            .help("Open the folder that holds history, schedules and quarantine")

                            Spacer()
                        }
                    }
                    .padding(.vertical, 4)
                } label: {
                    Text("Saved data")
                }

                ActivityList()
            }
            .padding(24)
            .frame(maxWidth: 980, alignment: .leading)
        }
    }
}

private struct DiagnosticRow: View {
    var title: String
    var value: String
    var detail: String?
    var systemImage: String

    init(title: String, value: String, detail: String? = nil, systemImage: String) {
        self.title = title
        self.value = value
        self.detail = detail
        self.systemImage = systemImage
    }

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: systemImage)
                .foregroundStyle(.secondary)
                .frame(width: 22)

            Text(title)
                .frame(width: 120, alignment: .leading)
                .foregroundStyle(.secondary)

            VStack(alignment: .leading, spacing: 2) {
                // Multi-line values (daemon output, transcripts) are shown in full.
                Text(value)
                    .lineLimit(value.contains("\n") ? 12 : 1)
                    .truncationMode(.middle)
                    .font(value.contains("\n") ? .caption.monospaced() : .body)
                    .textSelection(.enabled)

                if let detail, !detail.isEmpty {
                    Text(detail)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                        .textSelection(.enabled)
                }
            }

            Spacer(minLength: 0)
        }
    }
}
