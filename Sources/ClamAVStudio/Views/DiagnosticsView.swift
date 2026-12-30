import SwiftUI

struct DiagnosticsView: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                GroupBox {
                    VStack(alignment: .leading, spacing: 12) {
                        DiagnosticRow(title: "Selected", value: model.effectiveBackend.displayName, systemImage: "checkmark.circle")
                        DiagnosticRow(title: "clamscan", value: model.installation.scanner?.path ?? "Not detected", systemImage: "terminal")
                        DiagnosticRow(title: "clamdscan", value: model.installation.daemonScanner?.path ?? "Not detected", systemImage: "bolt.horizontal")
                        DiagnosticRow(title: "clamd", value: model.installation.daemon?.path ?? "Not detected", systemImage: "server.rack")
                        if model.advancedOptionsEnabled {
                            DiagnosticRow(title: "YARA", value: model.installation.yara?.path ?? "Not detected", systemImage: "doc.badge.gearshape")
                        }
                        DiagnosticRow(title: "freshclam", value: model.installation.updater?.path ?? "Not detected", systemImage: "arrow.triangle.2.circlepath")
                    }
                    .padding(.vertical, 4)
                } label: {
                    FieldLabel(
                        "Backends",
                        helpTitle: "Backends",
                        helpMessage: "Backends are the scanner tools ClamAV Studio can call. Normal users usually only need clamscan; daemon mode uses clamdscan and clamd."
                    )
                }

                GroupBox {
                    VStack(alignment: .leading, spacing: 12) {
                        DiagnosticRow(
                            title: "Readiness",
                            value: model.daemonReadiness.canScan ? "Ready" : "Needs setup",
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
                                title: "Sample",
                                value: sampleConfigurationPath.path,
                                systemImage: "doc.on.doc"
                            )
                        }
                        if !model.daemonReadiness.diagnosticOutput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                            DiagnosticRow(
                                title: "Diagnostic",
                                value: model.daemonReadiness.diagnosticOutput.trimmingCharacters(in: .whitespacesAndNewlines),
                                systemImage: "waveform.path.ecg"
                            )
                        }
                        if !model.daemonSetupTranscript.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                            DiagnosticRow(
                                title: "Setup",
                                value: model.daemonSetupTranscript.trimmingCharacters(in: .whitespacesAndNewlines),
                                systemImage: "wrench.and.screwdriver"
                            )
                        }
                    }
                    .padding(.vertical, 4)
                } label: {
                    FieldLabel(
                        "Daemon",
                        helpTitle: "Daemon Diagnostics",
                        helpMessage: "This shows whether daemon mode has a usable config and whether clamdscan can actually talk to the background service."
                    )
                }

                GroupBox {
                    VStack(alignment: .leading, spacing: 12) {
                        if model.packageManagers.isEmpty {
                            DiagnosticRow(title: "Managers", value: "None detected", systemImage: "shippingbox")
                        } else {
                            ForEach(model.packageManagers) { manager in
                                DiagnosticRow(
                                    title: manager.kind.displayName,
                                    value: manager.versionDescription ?? manager.executable.path,
                                    systemImage: "shippingbox"
                                )
                            }
                        }
                    }
                    .padding(.vertical, 4)
                } label: {
                    FieldLabel(
                        "Engine Updates",
                        helpTitle: "Engine Updates",
                        helpMessage: "The engine is the scanner program. This area shows which package manager can update it."
                    )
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
                            title: "Freshness",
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
                            DiagnosticRow(title: "CVD certs", value: certsDirectory.path, systemImage: "checkmark.seal")
                        }
                    }
                    .padding(.vertical, 4)
                } label: {
                    FieldLabel(
                        "Definitions",
                        helpTitle: "Definitions",
                        helpMessage: "Definitions are the malware signatures used during scans. If they are missing or empty, scans cannot be trusted."
                    )
                }

                GroupBox {
                    VStack(alignment: .leading, spacing: 12) {
                        if model.advancedOptionsEnabled {
                            DiagnosticRow(title: "YARA rules", value: model.yaraRulesPath.isEmpty ? "Not configured" : model.yaraRulesPath, systemImage: "doc.badge.gearshape")
                        }
                        DiagnosticRow(title: "clamd config", value: model.clamdConfigPath.isEmpty ? "Not configured" : model.clamdConfigPath, systemImage: "gearshape.2")
                        DiagnosticRow(title: "Folder Watch", value: model.folderWatchEnabled ? "Enabled" : "Disabled", detail: model.folderWatchStatus, systemImage: "eye")
                        DiagnosticRow(title: "Schedules", value: "\(model.schedules.count)", systemImage: "calendar")
                    }
                    .padding(.vertical, 4)
                } label: {
                    FieldLabel(
                        "Advanced",
                        helpTitle: "Advanced Diagnostics",
                        helpMessage: "These rows show optional features and saved paths. They are mainly useful when troubleshooting setup."
                    )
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
                    FieldLabel(
                        "System",
                        helpTitle: "System Diagnostics",
                        helpMessage: "These system measurements can help explain why a scan is slower than expected. They do not affect scan coverage."
                    )
                }

                GroupBox {
                    VStack(alignment: .leading, spacing: 12) {
                        DiagnosticRow(
                            title: "Permission",
                            value: model.notificationPermission.displayName,
                            systemImage: "bell.badge"
                        )
                        DiagnosticRow(
                            title: "Last delivery",
                            value: model.notificationDeliveryStatus,
                            systemImage: "paperplane"
                        )

                        HStack {
                            Button {
                                model.sendTestNotification()
                            } label: {
                                Label("Send Test", systemImage: "bell")
                            }

                            Button {
                                model.refreshNotificationSettings()
                            } label: {
                                Label("Refresh", systemImage: "arrow.clockwise")
                            }

                            if model.notificationPermission == .denied {
                                Button {
                                    model.openNotificationSettings()
                                } label: {
                                    Label("Open Settings", systemImage: "gearshape")
                                }
                            }

                            Spacer()
                        }
                    }
                    .padding(.vertical, 4)
                } label: {
                    FieldLabel(
                        "Notifications",
                        helpTitle: "Notifications",
                        helpMessage: "This checks whether macOS allows ClamAV Studio to show scan and update alerts."
                    )
                }

                GroupBox {
                    VStack(alignment: .leading, spacing: 12) {
                        DiagnosticRow(title: "History", value: "\(model.reports.count) scan(s)", systemImage: "clock.arrow.circlepath")
                        DiagnosticRow(title: "Quarantine", value: "\(model.quarantineItems.count) item(s)", systemImage: "shippingbox")

                        HStack {
                            Button {
                                model.exportDiagnostics()
                            } label: {
                                Label("Export Diagnostics", systemImage: "square.and.arrow.up")
                            }
                            .help("Save a support report with detected paths, readiness checks, recent activity, and recent command output.")

                            Button {
                                model.revealSupportDirectory()
                            } label: {
                                Label("Reveal App Support", systemImage: "finder")
                            }
                            .help("Open the local folder where ClamAV Studio stores history, schedules, and quarantine records.")

                            Spacer()
                        }
                    }
                    .padding(.vertical, 4)
                } label: {
                    FieldLabel(
                        "Storage",
                        helpTitle: "Storage",
                        helpMessage: "This is local app storage for scan history, schedules, quarantined files, and support exports."
                    )
                }
            }
            .padding(24)
            .frame(maxWidth: 980, alignment: .leading)
        }
        .navigationTitle("Diagnostics")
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
