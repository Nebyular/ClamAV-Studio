import ClamAVCore
import SwiftUI

/// Home for both interfaces: one status, the scan buttons, and what's protecting
/// this Mac. Advanced adds the engine and links to its own pages.
struct HomeView: View {
    @EnvironmentObject private var model: AppModel

    private var isAdvanced: Bool { model.interfaceMode == .advanced }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                topCard

                if !model.pendingThreats.isEmpty, model.liveScan == nil {
                    FindingsList(
                        findings: model.pendingThreats,
                        quarantineAction: model.quarantine,
                        ignoreAction: model.ignoreFinding,
                        quarantineAllAction: model.quarantineAll
                    )
                    .panelBackground()
                }

                ScanPresetButtons()

                protectionList
            }
            .padding(24)
            .frame(maxWidth: 820, alignment: .leading)
            .frame(maxWidth: .infinity)
        }
        .navigationTitle(isAdvanced ? "Home" : "ClamAV Studio")
    }

    // MARK: - Status

    @ViewBuilder
    private var topCard: some View {
        if let liveScan = model.liveScan {
            ScanProgressCard(liveScan: liveScan)
        } else if model.isCheckingInstallation {
            HStack(spacing: 12) {
                ProgressView().controlSize(.small)
                Text("Checking ClamAV…")
                    .foregroundStyle(.secondary)
            }
            .panelBackground(padding: 18)
        } else if model.setupIsBlocking {
            if isAdvanced {
                SetupAssistantPanel(compact: true)
            } else {
                setupCard
            }
        } else {
            StatusCard(status: model.homeStatus)
        }
    }

    private var setupCard: some View {
        HStack(alignment: .top, spacing: 14) {
            Image(systemName: "wrench.and.screwdriver")
                .font(.title)
                .foregroundStyle(.orange)
                .frame(width: 36)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 6) {
                Text("Finish setting up")
                    .font(.title2.weight(.semibold))
                if let step = model.setupSteps.first(where: { !$0.isComplete }) {
                    Text(step.detail)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                HStack(spacing: 10) {
                    Button(model.setupPrimaryActionTitle) {
                        model.runSetupAssistant()
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(!model.setupPrimaryActionEnabled)
                    if model.workState.isBusy {
                        ProgressView().controlSize(.small)
                        Text("\(model.workState.statusText)…")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    }
                }
                .padding(.top, 4)
            }
        }
        .panelBackground(padding: 18)
    }

    // MARK: - Protection

    private var protectionList: some View {
        VStack(alignment: .leading, spacing: 0) {
            Text("Protection")
                .font(.headline)
                .padding(.bottom, 8)

            definitionsRow

            if isAdvanced {
                Divider()
                ProtectionRow(
                    systemImage: "calendar.badge.clock",
                    isOn: model.nextScheduledScan != nil || model.downloadsGuardEnabled || model.folderWatchEnabled,
                    title: "Automation",
                    detail: model.automationSummary
                ) {
                    Button("Change") { model.selection = .automation }
                        .accessibilityLabel("Change automation")
                }
                Divider()
                ProtectionRow(
                    systemImage: model.resolvedBackend(model.effectiveBackend).systemImage,
                    isOn: true,
                    title: "Scan engine",
                    detail: model.engineSummary
                ) {
                    Button("Change") { model.selection = .scan }
                        .accessibilityLabel("Change scan engine")
                }
            } else {
                Divider()
                automaticScanRow
                Divider()
                downloadsRow
                if model.folderWatchEnabled {
                    Divider()
                    folderWatchRow
                }
            }

            // Advanced has Startup Items in the sidebar.
            if !isAdvanced {
                Divider()
                ProtectionRow(
                    systemImage: "power",
                    isOn: false,
                    title: "Startup items",
                    detail: "See what opens by itself on this Mac."
                ) {
                    Button("Show") { model.selection = .startup }
                        .accessibilityLabel("Show startup items")
                }
            }

            if model.fullDiskAccessState == .notGranted {
                Divider()
                ProtectionRow(
                    systemImage: "lock.shield",
                    isOn: false,
                    title: "Full Disk Access",
                    detail: "Off. Scans skip Mail, Messages and some app data."
                ) {
                    Button("Open Settings") { model.openFullDiskAccessSettings() }
                        .accessibilityLabel("Open Full Disk Access settings")
                }
            }

            // Advanced has Quarantine in the sidebar.
            if !isAdvanced, !model.quarantineItems.isEmpty {
                Divider()
                ProtectionRow(
                    systemImage: "shippingbox",
                    isOn: true,
                    title: "Quarantine",
                    detail: "\(counted(model.quarantineItems.count, "file")) locked away"
                ) {
                    Button("Show") { model.selection = .quarantine }
                        .accessibilityLabel("Show quarantine")
                }
            }
        }
        .panelBackground(padding: 16)
    }

    private var definitionsRow: some View {
        ProtectionRow(
            systemImage: "arrow.triangle.2.circlepath",
            isOn: model.definitionFreshness == .current,
            needsAttention: model.definitionFreshness == .stale || model.definitionFreshness == .unavailable,
            title: "Malware definitions",
            detail: model.definitionReadiness.latestUpdateAt == nil
                ? "Not downloaded yet"
                : "Updated \(model.definitionLastUpdatedText)"
        ) {
            if model.workState == .updating {
                ProgressView()
                    .controlSize(.small)
                    .accessibilityLabel("Updating")
            } else {
                Button("Update Now") { model.updateDefinitions() }
                    .disabled(!model.definitionReadiness.canUpdateDefinitions || model.workState.isBusy)
            }
        }
    }

    private var automaticScanRow: some View {
        ProtectionRow(
            systemImage: "calendar.badge.clock",
            isOn: model.simpleSchedule?.isEnabled == true || !model.otherEnabledSchedules.isEmpty,
            title: "Automatic scans",
            detail: model.automaticScanSummary
        ) {
            Menu("Change") {
                Section("Quick Scan") {
                    Button("Every Day at 2:00 AM") { model.setSimpleSchedule(.daily) }
                    Button("Every Day at 12:30 PM") { model.setSimpleSchedule(.daily, hour: 12, minute: 30) }
                    Button("Mondays at 2:00 AM") { model.setSimpleSchedule(.weekly) }
                    if model.simpleSchedule != nil {
                        Button("Turn Off") { model.setSimpleSchedule(nil) }
                    }
                }
                if !model.otherEnabledSchedules.isEmpty {
                    Divider()
                    Button("Show Other Schedules in Advanced") {
                        model.setInterfaceMode(.advanced)
                        model.selection = .automation
                    }
                }
            }
            .fixedSize()
            .accessibilityLabel("Change automatic scans")
        }
    }

    private var downloadsRow: some View {
        ProtectionRow(
            systemImage: "arrow.down.circle",
            isOn: model.downloadsGuardEnabled,
            title: "Check new downloads",
            detail: model.downloadsGuardEnabled
                ? model.downloadsGuardStatus
                : "Off. Turn this on to check files as soon as they finish downloading."
        ) {
            Toggle("Check new downloads", isOn: Binding(
                get: { model.downloadsGuardEnabled },
                set: { model.setDownloadsGuard($0) }
            ))
            .labelsHidden()
            .toggleStyle(.switch)
        }
    }

    private var folderWatchRow: some View {
        ProtectionRow(
            systemImage: "eye",
            isOn: true,
            title: "Folder Watch",
            detail: model.folderWatchStatus
        ) {
            Toggle("Folder Watch", isOn: Binding(
                get: { model.folderWatchEnabled },
                set: { model.setFolderWatch($0) }
            ))
            .labelsHidden()
            .toggleStyle(.switch)
        }
    }
}

private struct StatusCard: View {
    @EnvironmentObject private var model: AppModel
    var status: HomeStatus

    var body: some View {
        HStack(alignment: .center, spacing: 14) {
            Image(systemName: status.systemImage)
                .font(.system(size: 32, weight: .medium))
                .symbolRenderingMode(.hierarchical)
                .foregroundStyle(status.tint)
                .frame(width: 40)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 4) {
                Text(status.title)
                    .font(.title2.weight(.semibold))
                    .fixedSize(horizontal: false, vertical: true)
                Text(status.detail)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .lineLimit(4)
                    .fixedSize(horizontal: false, vertical: true)
                    .textSelection(.enabled)
            }
            Spacer(minLength: 12)
            switch status.action {
            case .updateDefinitions:
                Button("Update Now") { model.updateDefinitions() }
                    .buttonStyle(.borderedProminent)
                    .disabled(!model.definitionReadiness.canUpdateDefinitions || model.workState.isBusy)
            case .showHistory:
                Button("See Details") { model.selection = .history }
            case .continueFullScan:
                Button("Continue") { model.continueFullScan() }
                    .buttonStyle(.borderedProminent)
                    .disabled(!model.canStartQuickScan)
            case .none:
                EmptyView()
            }
        }
        .panelBackground(padding: 18)
    }
}

private struct ProtectionRow<Accessory: View>: View {
    var systemImage: String
    var isOn: Bool
    var needsAttention = false
    var title: String
    var detail: String
    @ViewBuilder var accessory: () -> Accessory

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: systemImage)
                .foregroundStyle(needsAttention ? Color.orange : (isOn ? Color.green : Color.secondary))
                .frame(width: 24)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .font(.body.weight(.medium))
                Text(detail)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
            }
            Spacer(minLength: 12)
            accessory()
        }
        .padding(.vertical, 9)
    }
}
