import ClamAVCore
import SwiftUI

/// The Advanced scan page: presets, a chosen target with engine and profile
/// controls, then the latest result.
struct ScanView: View {
    @EnvironmentObject private var model: AppModel

    private var isBusy: Bool { model.workState.isBusy }

    var body: some View {
        ScrollViewReader { proxy in
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                Color.clear.frame(height: 0).id("top")
                // Progress is always first, so starting a scan is never invisible.
                if let liveScan = model.liveScan {
                    ScanProgressCard(liveScan: liveScan, showsTranscript: true)
                }

                GroupBox {
                    ScanPresetButtons()
                        .padding(.vertical, 4)
                } label: {
                    FieldLabel(
                        "Scan Now",
                        helpTitle: "Scan Now",
                        helpMessage: "Quick Scan checks where malware usually lands. Full Scan checks your home folder, apps and shared folders, skipping macOS system files, other drives and cloud-only files. You can also drop files onto this window or the Dock icon."
                    )
                }

                GroupBox {
                    VStack(alignment: .leading, spacing: 14) {
                        targetRow

                        Divider()

                        FieldLabel(
                            "Engine",
                            helpTitle: "Scan Engine",
                            helpMessage: "Fast Engine keeps ClamAV loaded and uses every processor core; it is the best choice for almost everything. ClamAV runs a separate process per scan and offers the Deep and Archives profiles. ClamAV Daemon uses a clamd you configured yourself. YARA uses custom research rules."
                        )

                        Picker("Engine", selection: $model.selectedBackend) {
                            ForEach(model.visibleBackends) { backend in
                                Text(backend.displayName).tag(backend)
                            }
                        }
                        .pickerStyle(.segmented)
                        .labelsHidden()
                        .onChange(of: model.selectedBackend) { _ in
                            model.selectedBackendDidChange()
                        }

                        BackendDetailView(backend: model.selectedBackend)

                        if model.selectedBackend == .engine {
                            EngineStatusRow()
                        }

                        if model.selectedBackend == .clamdscan {
                            DaemonReadinessView()
                        }

                        if model.selectedBackend == .yara {
                            YaraReadinessView()
                        } else if !model.availableProfiles.isEmpty {
                            FieldLabel(
                                model.selectedBackend == .clamdscan ? "Daemon strategy" : "Profile",
                                helpTitle: model.selectedBackend == .clamdscan ? "Daemon Strategy" : "Scan Profile",
                                helpMessage: model.selectedBackend == .clamdscan
                                    ? "The daemon's depth and archive limits come from clamd.conf. Standard and Multiscan only change how the target is handed to it."
                                    : "Profiles adjust how hard ClamAV looks. More thorough profiles take longer, especially on archives and backups."
                            )

                            Picker("Profile", selection: $model.selectedProfile) {
                                ForEach(model.availableProfiles) { profile in
                                    Text(profile.displayName(for: model.selectedBackend)).tag(profile)
                                }
                            }
                            .pickerStyle(.segmented)
                            .labelsHidden()
                            .onChange(of: model.selectedProfile) { _ in
                                model.saveSettings()
                            }

                            ScanProfileDetail(profile: model.selectedProfile, backend: model.selectedBackend)
                        }

                        if model.selectedBackend != .clamdscan {
                            Toggle(isOn: $model.recursiveScan) {
                                Label("Scan folders inside folders", systemImage: "point.3.connected.trianglepath.dotted")
                            }
                            .toggleStyle(.switch)
                            .onChange(of: model.recursiveScan) { _ in
                                model.saveSettings()
                            }
                        }

                        HStack {
                            Button {
                                model.updateDefinitions()
                            } label: {
                                Label("Update Definitions", systemImage: "arrow.triangle.2.circlepath")
                            }
                            .disabled(!model.definitionReadiness.canUpdateDefinitions || isBusy)

                            Spacer()

                            if let reason = model.startScanBlockedReason, model.liveScan == nil {
                                Text(reason)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                    .lineLimit(2)
                            }

                            Button {
                                model.startScan()
                            } label: {
                                Label("Scan \(model.scanTarget?.lastPathComponent ?? "Target")", systemImage: "magnifyingglass")
                            }
                            .buttonStyle(.borderedProminent)
                            .controlSize(.large)
                            .disabled(!model.canStartScan)
                            .keyboardShortcut("r", modifiers: [.command])
                        }
                    }
                    // Settings for a running scan cannot change mid-way.
                    .disabled(isBusy)
                    .padding(.vertical, 4)
                } label: {
                    FieldLabel(
                        "Custom Scan",
                        helpTitle: "Custom Scan",
                        helpMessage: "Choose a file or folder and how to scan it. Schedules and Folder Watch also use this target."
                    )
                }

                definitionsRow

                if let report = model.latestReport, model.liveScan == nil {
                    GroupBox {
                        VStack(alignment: .leading, spacing: 12) {
                            ScanResultHeader(report: report, friendly: false)
                            Divider()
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
                    } label: {
                        FieldLabel(
                            "Latest Result",
                            helpTitle: "Scan Results",
                            helpMessage: "Quarantine moves a file somewhere safe where it can't run. Ignore acknowledges only this saved result and leaves the file in place; future scans can still detect it."
                        )
                    }
                }
            }
            .padding(24)
            .frame(maxWidth: 980, alignment: .leading)
            .frame(maxWidth: .infinity)
        }
        .onChange(of: model.liveScan != nil) { isScanning in
            // Bring the progress card into view when a scan starts.
            if isScanning {
                withAnimation { proxy.scrollTo("top", anchor: .top) }
            }
        }
        }
        .navigationTitle("Scan")
    }

    private var targetRow: some View {
        HStack(spacing: 12) {
            Image(systemName: model.scanTarget?.hasDirectoryPath == false ? "doc" : "folder")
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
                Label("Choose…", systemImage: "folder.badge.plus")
            }
        }
    }

    private var definitionsRow: some View {
        HStack(spacing: 12) {
            Image(systemName: model.definitionReadiness.canScanWithClamAV ? "checkmark.seal.fill" : "exclamationmark.triangle.fill")
                .foregroundStyle(model.definitionReadiness.canScanWithClamAV ? .green : .orange)
                .frame(width: 22)
            VStack(alignment: .leading, spacing: 2) {
                Text(model.definitionReadiness.statusMessage)
                    .font(.subheadline.weight(.semibold))
                Text(model.definitionReadiness.signatureFiles.isEmpty
                     ? (model.definitionReadiness.databaseDirectory?.path ?? "No database directory")
                     : "\(model.definitionLastUpdatedText) · \(model.definitionReadiness.signatureFiles.joined(separator: ", "))")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .textSelection(.enabled)
            }
            Spacer()
        }
        .panelBackground(padding: 12)
    }
}

/// Shows whether the fast engine is loaded and how long it stays loaded.
struct EngineStatusRow: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        HStack(spacing: 10) {
            Circle()
                .fill(color)
                .frame(width: 8, height: 8)
                .accessibilityHidden(true)
            Text(text)
                .font(.caption)
                .foregroundStyle(.secondary)
            Spacer()
            if model.installation.daemon == nil {
                Text("clamd not found · using ClamAV")
                    .font(.caption)
                    .foregroundStyle(.orange)
            } else {
                Picker("Keep loaded", selection: Binding(
                    get: { model.engineKeepAlive },
                    set: { model.setEngineKeepAlive($0) }
                )) {
                    ForEach(EngineKeepAlive.allCases) { option in
                        Text(option.displayName).tag(option)
                    }
                }
                .controlSize(.small)
                .fixedSize()
                .help("The engine holds about 1 GB of signatures in memory while loaded.")
            }
        }
    }

    private var text: String {
        switch model.engineState {
        case .stopped: return "Engine not loaded. The first scan loads signatures, which takes a few seconds."
        case .starting: return "Loading signatures…"
        case .ready: return "Engine loaded. Scans start instantly."
        case .failed(let message): return "Engine problem: \(message)"
        }
    }

    private var color: Color {
        switch model.engineState {
        case .stopped: return .secondary
        case .starting: return .yellow
        case .ready: return .green
        case .failed: return .red
        }
    }
}
