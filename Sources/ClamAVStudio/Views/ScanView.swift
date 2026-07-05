import ClamAVCore
import SwiftUI

struct ScanView: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                GroupBox {
                    HStack(spacing: 12) {
                        Image(systemName: targetSymbol)
                            .font(.title2)
                            .foregroundStyle(.secondary)
                            .frame(width: 28)

                        VStack(alignment: .leading, spacing: 4) {
                            Text(model.scanTarget?.lastPathComponent ?? "No target selected")
                                .font(.headline)
                                .lineLimit(1)
                            Text(model.scanTarget?.path ?? "Choose a file or folder to scan.")
                                .font(.subheadline)
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                                .truncationMode(.middle)
                        }

                        Spacer(minLength: 12)

                        Button {
                            model.chooseScanTarget()
                        } label: {
                            Label("Choose", systemImage: "folder.badge.plus")
                        }
                        .disabled(model.workState.isBusy)
                    }
                    .padding(.vertical, 3)
                } label: {
                    FieldLabel(
                        "Target",
                        helpTitle: "Scan Target",
                        helpMessage: "This is the file or folder ClamAV Studio will check. For a first test, pick Downloads or a specific file instead of an entire drive."
                    )
                }

                GroupBox {
                    VStack(alignment: .leading, spacing: 14) {
                        FieldLabel(
                            "Scan Mode",
                            helpTitle: "Scan Mode",
                            helpMessage: "ClamAV is the normal one-click scanner. ClamAV Daemon can be faster for repeat work after setup. YARA is for custom research rules and stays behind Advanced Options."
                        )

                        Picker("", selection: $model.selectedBackend) {
                            ForEach(model.visibleBackends) { backend in
                                Text(backend.displayName).tag(backend)
                            }
                        }
                        .pickerStyle(.segmented)
                        .onChange(of: model.selectedBackend) { _ in
                            model.saveSettings()
                        }

                        BackendDetailView(backend: model.selectedBackend)

                        if model.selectedBackend == .clamdscan {
                            DaemonReadinessView()
                        }

                        FieldLabel(
                            "Profile",
                            helpTitle: "Scan Profile",
                            helpMessage: "Profiles adjust how hard ClamAV looks. More thorough profiles can take longer, especially on archives, backup folders, or large downloads."
                        )

                        Picker("", selection: $model.selectedProfile) {
                            ForEach(ScanProfile.allCases) { profile in
                                Text(profile.displayName).tag(profile)
                            }
                        }
                        .pickerStyle(.segmented)
                        .onChange(of: model.selectedProfile) { _ in
                            model.saveSettings()
                        }

                        ScanProfileDetail(profile: model.selectedProfile)

                        Toggle(isOn: $model.recursiveScan) {
                            HStack(spacing: 6) {
                                Label("Recursive folder scans", systemImage: "point.3.connected.trianglepath.dotted")
                                HelpButton(
                                    title: "Recursive Folder Scans",
                                    message: "When this is on, scanning a folder also scans folders inside it. Leave it on for normal use; turn it off only when you want to check one folder level."
                                )
                            }
                        }
                        .toggleStyle(.switch)
                        .onChange(of: model.recursiveScan) { _ in
                            model.saveSettings()
                        }

                        HStack {
                            Button {
                                model.updateDefinitions()
                            } label: {
                                Label("Update Definitions", systemImage: "arrow.triangle.2.circlepath")
                            }
                            .disabled(!model.definitionReadiness.canUpdateDefinitions || model.workState.isBusy)

                            Spacer()

                            Button {
                                model.startScan()
                            } label: {
                                Label("Start Scan", systemImage: "play.fill")
                            }
                            .buttonStyle(.borderedProminent)
                            .controlSize(.large)
                            .disabled(!model.canStartScan)

                            Button {
                                model.cancelScan()
                            } label: {
                                Label("Cancel", systemImage: "stop.fill")
                            }
                            .controlSize(.large)
                            .disabled(model.workState != .scanning)
                        }
                    }
                    .padding(.vertical, 4)
                } label: {
                    FieldLabel(
                        "Scan Profile",
                        helpTitle: "Scan Profile",
                        helpMessage: "Mode chooses the scanning backend. Profile chooses how thorough the scan should be. Balanced ClamAV is the recommended everyday pairing."
                    )
                }

                if model.selectedBackend != .yara {
                    GroupBox {
                        HStack(spacing: 12) {
                            Image(systemName: model.definitionReadiness.canScanWithClamAV ? "checkmark.seal.fill" : "exclamationmark.triangle.fill")
                                .font(.title3)
                                .foregroundStyle(model.definitionReadiness.canScanWithClamAV ? .green : .orange)
                                .frame(width: 28)

                            VStack(alignment: .leading, spacing: 4) {
                                HStack(spacing: 6) {
                                    Text(model.definitionReadiness.statusMessage)
                                        .font(.headline)
                                    HelpButton(
                                        title: "Definitions",
                                        message: "Definitions are ClamAV's malware signature database. Update them regularly so scans can recognize current threats."
                                    )
                                }
                                Text(definitionDetail)
                                    .font(.subheadline)
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                                    .truncationMode(.middle)
                                    .textSelection(.enabled)
                            }

                            Spacer(minLength: 12)
                        }
                        .padding(.vertical, 4)
                    } label: {
                        FieldLabel(
                            "Definitions",
                            helpTitle: "Definitions",
                            helpMessage: "Definitions are ClamAV's malware signature database. If this section says ready, ClamAV has databases available for scanning."
                        )
                    }
                }

                if let liveScan = model.liveScan {
                    LiveScanView(liveScan: liveScan)
                }

                GroupBox {
                    VStack(alignment: .leading, spacing: 12) {
                        if let report = model.latestReport {
                            ScanResultSummary(report: report)
                            Divider()
                            FindingsList(
                                findings: report.findings,
                                quarantinedPaths: model.quarantinedOriginalPaths,
                                quarantineAction: model.quarantine
                            )
                        } else {
                            EmptyStateView(
                                systemImage: "doc.text.magnifyingglass",
                                title: "No Scan Results",
                                detail: "Results will appear after the first scan."
                            )
                            .frame(maxWidth: .infinity, minHeight: 170)
                        }
                    }
                } label: {
                    FieldLabel(
                        "Results",
                        helpTitle: "Scan Results",
                        helpMessage: "Findings are items ClamAV reported as suspicious or malicious. Quarantine moves a finding out of its original location after you review it."
                    )
                }
            }
            .padding(24)
            .frame(maxWidth: 980, alignment: .leading)
        }
        .navigationTitle("Scan")
    }

    private var targetSymbol: String {
        guard let target = model.scanTarget else { return "folder" }
        var isDirectory: ObjCBool = false
        if FileManager.default.fileExists(atPath: target.path, isDirectory: &isDirectory), isDirectory.boolValue {
            return "folder"
        }
        return "doc"
    }

    private var definitionDetail: String {
        if !model.definitionReadiness.signatureFiles.isEmpty {
            return model.definitionReadiness.signatureFiles.joined(separator: ", ")
        }

        return model.definitionReadiness.databaseDirectory?.path ?? "No database directory"
    }
}

private struct ScanProfileDetail: View {
    var profile: ScanProfile

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: icon)
                .foregroundStyle(.secondary)
                .frame(width: 22)

            VStack(alignment: .leading, spacing: 4) {
                Text(profile.plainLanguageSummary)
                    .font(.subheadline.weight(.medium))
                    .fixedSize(horizontal: false, vertical: true)
                Text(profile.userCaution)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            Spacer(minLength: 0)
        }
        .padding(10)
        .background(.quaternary.opacity(0.55), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
    }

    private var icon: String {
        switch profile {
        case .balanced:
            return "gauge.medium"
        case .deep:
            return "magnifyingglass.circle"
        case .archives:
            return "archivebox"
        case .multiscan:
            return "square.stack.3d.up"
        }
    }
}

private struct DaemonReadinessView: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .top, spacing: 12) {
                Image(systemName: icon)
                    .font(.title3)
                    .foregroundStyle(color)
                    .frame(width: 22)

                VStack(alignment: .leading, spacing: 4) {
                    HStack(spacing: 6) {
                        Text(title)
                            .font(.subheadline.weight(.medium))
                            .lineLimit(2)
                            .fixedSize(horizontal: false, vertical: true)
                        HelpButton(
                            title: "ClamAV Daemon",
                            message: "Daemon mode keeps ClamAV running in the background. It can be quicker for repeat scans, but it needs a working clamd configuration first."
                        )
                    }

                    Text(detail)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(2)
                        .truncationMode(.middle)
                        .textSelection(.enabled)
                }

                Spacer(minLength: 12)

                if model.workState == .configuring {
                    ProgressView()
                        .controlSize(.small)
                }
            }

            if !model.daemonReadiness.canScan {
                HStack(spacing: 8) {
                    if model.daemonSetupServiceManagers.isEmpty {
                        Text("Service: manual")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    } else {
                        Picker("Service", selection: Binding(
                            get: { model.selectedDaemonServicePackageManager ?? model.daemonSetupServiceManagers.first?.kind },
                            set: { model.selectedDaemonServicePackageManager = $0 }
                        )) {
                            ForEach(model.daemonSetupServiceManagers) { manager in
                                Text(manager.kind.displayName).tag(Optional(manager.kind))
                            }
                        }
                        .pickerStyle(.menu)
                        .frame(width: 150)
                    }

                    Button {
                        model.setupDaemon()
                    } label: {
                        Label(model.daemonSetupButtonTitle, systemImage: "wrench.and.screwdriver")
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                    .disabled(!model.canRunDaemonSetup)

                    Button {
                        model.useClamAVMode()
                    } label: {
                        Label("Use ClamAV", systemImage: "checkmark.shield")
                    }
                    .controlSize(.small)

                    Spacer(minLength: 8)

                    Button {
                        model.chooseClamdConfiguration()
                    } label: {
                        Image(systemName: "doc.badge.gearshape")
                    }
                    .buttonStyle(.borderless)
                    .help("Choose clamd.conf")
                    .disabled(model.workState.isBusy)

                    Button {
                        model.refreshInstallation()
                    } label: {
                        Image(systemName: "arrow.clockwise")
                    }
                    .buttonStyle(.borderless)
                    .help("Refresh daemon status")
                    .disabled(model.workState.isBusy)
                }

                if !setupDetail.isEmpty {
                    Text(setupDetail)
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                        .lineLimit(2)
                        .truncationMode(.middle)
                        .textSelection(.enabled)
                }
            }
        }
        .padding(10)
        .background(.quaternary.opacity(0.55), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
    }

    private var title: String {
        model.daemonReadiness.canScan ? "Daemon ready" : model.daemonReadiness.statusMessage
    }

    private var detail: String {
        if let configurationPath = model.daemonReadiness.configurationPath {
            return configurationPath.path
        }

        if let sampleConfigurationPath = model.daemonReadiness.sampleConfigurationPath {
            return "Sample: \(sampleConfigurationPath.path)"
        }

        return "Use ClamAV mode until clamd is configured and running."
    }

    private var setupDetail: String {
        model.daemonSetupTranscript
            .components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
            .suffix(2)
            .joined(separator: "\n")
    }

    private var icon: String {
        if model.daemonReadiness.canScan {
            return "checkmark.seal.fill"
        }

        switch model.daemonReadiness.configurationState {
        case .unavailable:
            return "xmark.octagon.fill"
        case .missing, .sampleOnly, .exampleTemplate:
            return "exclamationmark.triangle.fill"
        case .ready:
            return "server.rack"
        }
    }

    private var color: Color {
        if model.daemonReadiness.canScan {
            return .green
        }

        return model.daemonReadiness.configurationState == .unavailable ? .red : .orange
    }
}

private struct BackendDetailView: View {
    var backend: ScanBackend

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: icon)
                .foregroundStyle(.secondary)
                .frame(width: 22)

                VStack(alignment: .leading, spacing: 4) {
                    HStack(spacing: 8) {
                        Text(backend.shortDescription)
                            .font(.subheadline.weight(.medium))
                        HelpButton(
                            title: backend.displayName,
                            message: backend.plainLanguageDetail
                        )
                        Text(backend.commandName)
                            .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(.tertiary, in: Capsule())
                }

                Text(backend.description)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            Spacer(minLength: 0)
        }
        .padding(10)
        .background(.quaternary.opacity(0.55), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
    }

    private var icon: String {
        switch backend {
        case .clamscan:
            return "checkmark.shield"
        case .clamdscan:
            return "server.rack"
        case .yara:
            return "doc.badge.gearshape"
        }
    }
}

private struct LiveScanView: View {
    var liveScan: LiveScanState

    var body: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 12) {
                HStack {
                    progressView
                    Text(liveScan.isCancelling ? "Cancelling..." : "Scanning \(liveScan.target.lastPathComponent)")
                        .font(.headline)
                    Spacer()
                    Text(liveScan.backend.displayName)
                        .foregroundStyle(.secondary)
                }

                HStack(spacing: 18) {
                    ResultStat(title: "Seen", value: "\(liveScan.scannedFileCount)")
                    if let estimatedFileCount = liveScan.estimatedFileCount {
                        ResultStat(title: "Queued", value: "\(estimatedFileCount)")
                    }
                    ResultStat(title: "Findings", value: "\(liveScan.findings.count)")
                    ResultStat(title: "Elapsed", value: liveScan.elapsedSeconds.formatted(.number.precision(.fractionLength(1))) + "s")
                    Spacer(minLength: 0)
                }

                if let statusText {
                    Text(statusText)
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                        .textSelection(.enabled)
                }

                if !liveScan.transcriptLines.isEmpty {
                    Text(liveScan.transcriptLines.suffix(5).joined(separator: "\n"))
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .lineLimit(5)
                        .textSelection(.enabled)
                }
            }
            .padding(.vertical, 4)
        } label: {
            FieldLabel(
                "Live Progress",
                helpTitle: "Live Progress",
                helpMessage: "Seen is how many files have reported back. Queued is the app's estimate before the scan starts. Daemon mode may report less detail than normal ClamAV."
            )
        }
    }

    @ViewBuilder
    private var progressView: some View {
        if let progressFraction {
            ProgressView(value: progressFraction)
                .frame(width: 42)
        } else {
            ProgressView()
        }
    }

    private var progressFraction: Double? {
        guard let estimatedFileCount = liveScan.estimatedFileCount, estimatedFileCount > 0 else {
            return nil
        }

        return min(Double(liveScan.scannedFileCount) / Double(estimatedFileCount), 1)
    }

    private var statusText: String? {
        liveScan.currentFile ?? liveScan.statusMessage
    }
}

private struct ScanResultSummary: View {
    var report: ScanReport

    var body: some View {
        HStack(alignment: .top, spacing: 20) {
            ResultStat(title: "Files", value: report.summary.scannedFiles.map(String.init) ?? "-")
            ResultStat(title: "Findings", value: String(report.findings.count))
            ResultStat(title: "Data", value: report.summary.dataScanned ?? "-")
            ResultStat(title: "Time", value: elapsed)
            Spacer(minLength: 0)
        }
        .padding(.vertical, 4)
    }

    private var elapsed: String {
        if let seconds = report.summary.elapsedSeconds {
            return seconds.formatted(.number.precision(.fractionLength(2))) + "s"
        }

        return report.endedAt.timeIntervalSince(report.startedAt).formatted(.number.precision(.fractionLength(2))) + "s"
    }
}

private struct ResultStat: View {
    var title: String
    var value: String

    var body: some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(title)
                .font(.caption)
                .foregroundStyle(.secondary)
            Text(value)
                .font(.headline.monospacedDigit())
                .lineLimit(1)
                .minimumScaleFactor(0.75)
        }
        .frame(minWidth: 84, alignment: .leading)
    }
}
