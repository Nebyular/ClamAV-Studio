import ClamAVCore
import SwiftUI

/// Advanced only: choose what to scan and how. Quick and Full Scan live on
/// Home and in the toolbar, and past results live in History.
struct ScanView: View {
    @EnvironmentObject private var model: AppModel
    /// Set when a scan ends while this page is open, so its result appears here.
    @State private var finishedReportID: UUID?

    private var finishedReport: ScanReport? {
        guard model.liveScan == nil, let finishedReportID else { return nil }
        return model.reports.first { $0.id == finishedReportID }
    }

    var body: some View {
        ScrollViewReader { proxy in
            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    Color.clear.frame(height: 0).id("top")
                    // Progress is always first, so starting a scan is never invisible.
                    if let liveScan = model.liveScan {
                        ScanProgressCard(liveScan: liveScan, showsTranscript: true)
                    } else if let report = finishedReport {
                        resultCard(report)
                    }

                    scanForm
                        // Options can't change part-way through a scan.
                        .disabled(model.workState.isBusy)
                }
                .padding(24)
                .frame(maxWidth: 820, alignment: .leading)
                .frame(maxWidth: .infinity)
            }
            .onChange(of: model.liveScan != nil) { isScanning in
                finishedReportID = isScanning ? nil : model.latestReport?.id
                withAnimation { proxy.scrollTo("top", anchor: .top) }
            }
        }
        .navigationTitle("Scan")
    }

    private var scanForm: some View {
        VStack(alignment: .leading, spacing: 16) {
            targetRow

            Divider()

            HStack(spacing: 12) {
                Text("Engine")
                    .frame(width: 70, alignment: .leading)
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
            }
            optionText(model.selectedBackend.plainLanguageDetail)

            switch model.selectedBackend {
            case .engine:
                EngineStatusRow()
            case .clamdscan:
                DaemonReadinessView()
            case .yara:
                YaraReadinessView()
            case .clamscan:
                EmptyView()
            }

            if !model.availableProfiles.isEmpty {
                HStack(spacing: 12) {
                    Text(model.selectedBackend == .clamdscan ? "Method" : "Depth")
                        .frame(width: 70, alignment: .leading)
                    Picker("Depth", selection: $model.selectedProfile) {
                        ForEach(model.availableProfiles) { profile in
                            Text(profile.displayName(for: model.selectedBackend)).tag(profile)
                        }
                    }
                    .pickerStyle(.segmented)
                    .labelsHidden()
                    .onChange(of: model.selectedProfile) { _ in
                        model.saveSettings()
                    }
                }
                optionText("\(model.selectedProfile.plainLanguageSummary(for: model.selectedBackend)) \(model.selectedProfile.userCaution(for: model.selectedBackend))")
            }

            if model.selectedBackend != .clamdscan {
                Toggle("Include subfolders", isOn: $model.recursiveScan)
                    .onChange(of: model.recursiveScan) { _ in
                        model.saveSettings()
                    }
            }

            Divider()

            HStack(alignment: .center) {
                if let reason = model.startScanBlockedReason, model.liveScan == nil {
                    Text(reason)
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .lineLimit(2)
                }
                Spacer()
                Button {
                    model.startScan()
                } label: {
                    Text("Start Scan")
                        .frame(minWidth: 90)
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.large)
                .disabled(!model.canStartScan)
            }
        }
        .panelBackground(padding: 18)
    }

    private func optionText(_ text: String) -> some View {
        Text(text)
            .font(.subheadline)
            .foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
            .padding(.leading, 82)
            .padding(.top, -8)
    }

    private func resultCard(_ report: ScanReport) -> some View {
        HStack(alignment: .center) {
            ScanResultHeader(report: report)
            if !report.unreviewedMalwareFindings.isEmpty {
                Button("Review") { model.selection = .overview }
                    .buttonStyle(.borderedProminent)
            } else {
                Button("See Details") { model.selection = .history }
            }
        }
        .panelBackground(padding: 16)
    }

    private var targetRow: some View {
        HStack(spacing: 12) {
            Image(systemName: model.scanTarget?.hasDirectoryPath == false ? "doc" : "folder")
                .font(.title2)
                .foregroundStyle(.secondary)
                .frame(width: 28)
                .accessibilityHidden(true)

            VStack(alignment: .leading, spacing: 3) {
                Text(model.scanTarget?.lastPathComponent ?? "Nothing chosen")
                    .font(.headline)
                    .lineLimit(1)
                Text(model.scanTarget?.path ?? "Choose a file or folder to scan.")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .help(model.scanTarget?.path ?? "")
            }

            Spacer(minLength: 12)

            Button("Choose…") { model.chooseScanTarget() }
                .accessibilityLabel("Choose what to scan")
        }
    }
}

/// Whether the fast engine is loaded. How long it stays loaded is in Settings.
struct EngineStatusRow: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        HStack(spacing: 8) {
            Circle()
                .fill(color)
                .frame(width: 8, height: 8)
                .accessibilityHidden(true)
            Text(text)
                .font(.subheadline)
                .foregroundStyle(.secondary)
        }
        .padding(.leading, 82)
    }

    private var text: String {
        if model.installation.daemon == nil {
            return "clamd isn't installed, so scans will use ClamAV instead."
        }
        switch model.engineState {
        case .stopped: return "Not loaded. The next scan takes a few seconds to start."
        case .starting: return "Loading definitions…"
        case .ready: return "Loaded and ready."
        case .failed(let message): return "The engine has a problem: \(message)"
        }
    }

    private var color: Color {
        if model.installation.daemon == nil { return .orange }
        switch model.engineState {
        case .stopped: return .secondary
        case .starting: return .yellow
        case .ready: return .green
        case .failed: return .red
        }
    }
}
