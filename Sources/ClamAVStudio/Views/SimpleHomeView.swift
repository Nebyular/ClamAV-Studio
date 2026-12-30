import ClamAVCore
import SwiftUI

/// Home for the Simple interface: one status card, three scan buttons and
/// plain-language details. Nothing technical is shown here.
struct SimpleHomeView: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                if let liveScan = model.liveScan {
                    ScanProgressCard(liveScan: liveScan)
                } else if model.setupNeedsAttention {
                    setupCard
                } else {
                    statusCard
                }

                ScanPresetButtons()

                if let report = model.latestReport, model.liveScan == nil, !report.findings.isEmpty || report.coverage != nil {
                    resultDetails(report)
                }

                protectionRows
            }
            .padding(24)
            .frame(maxWidth: 820, alignment: .leading)
            .frame(maxWidth: .infinity)
        }
        .navigationTitle("Home")
    }

    // MARK: - Status

    private var statusCard: some View {
        Group {
            if let report = model.latestReport {
                ScanResultHeader(report: report, friendly: true)
            } else {
                HStack(spacing: 12) {
                    Image(systemName: "shield.lefthalf.filled")
                        .font(.title)
                        .foregroundStyle(.tint)
                        .frame(width: 34)
                    VStack(alignment: .leading, spacing: 4) {
                        Text("Ready to check your Mac")
                            .font(.title3.weight(.semibold))
                        Text("Start with a Quick Scan. It checks the places malware usually lands and takes a minute or two.")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    }
                }
            }
        }
        .panelBackground(padding: 18)
    }

    private var setupCard: some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: "wrench.and.screwdriver")
                .font(.title)
                .foregroundStyle(.orange)
                .frame(width: 34)
            VStack(alignment: .leading, spacing: 6) {
                Text("A little setup is needed")
                    .font(.title3.weight(.semibold))
                if let step = model.setupSteps.first(where: { !$0.isComplete }) {
                    Text(step.detail)
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Button(model.setupPrimaryActionTitle) {
                    model.runSetupAssistant()
                }
                .buttonStyle(.borderedProminent)
                .disabled(!model.setupPrimaryActionEnabled)
                .padding(.top, 4)
            }
        }
        .panelBackground(padding: 18)
    }

    // MARK: - Results

    private func resultDetails(_ report: ScanReport) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            if !report.malwareFindings.isEmpty {
                Text("What was found")
                    .font(.headline)
                FindingsList(
                    findings: report.malwareFindings,
                    outcome: report.outcome,
                    quarantinedPaths: model.quarantinedOriginalPaths,
                    quarantineAction: model.quarantine,
                    ignoreAction: model.ignoreFinding,
                    reviewAgainAction: model.reviewFindingAgain,
                    quarantineAllAction: model.quarantineAll
                )
                .panelBackground()
            }
            CoverageSummaryView(report: report, friendly: true)
        }
    }

    // MARK: - Protection

    private var protectionRows: some View {
        VStack(alignment: .leading, spacing: 0) {
            Text("Protection")
                .font(.headline)
                .padding(.bottom, 8)

            ProtectionRow(
                systemImage: model.definitionFreshness == .stale ? "exclamationmark.arrow.circlepath" : "arrow.triangle.2.circlepath",
                tint: model.definitionFreshness == .stale ? .orange : .green,
                title: "Malware definitions",
                detail: model.definitionReadiness.latestUpdateAt == nil
                    ? "Not downloaded yet"
                    : "Updated \(model.definitionLastUpdatedText)"
            ) {
                Button("Update Now") { model.updateDefinitions() }
                    .disabled(!model.definitionReadiness.canUpdateDefinitions || model.workState.isBusy)
            }
            Divider()
            ProtectionRow(
                systemImage: "calendar.badge.clock",
                tint: model.simpleSchedule?.isEnabled == true ? .green : .secondary,
                title: "Automatic check",
                detail: model.simpleSchedule.map { "Quick Scan \($0.cadenceDescription.lowercased())" } ?? "Off"
            ) {
                Menu("Change") {
                    Button("Off") { model.setSimpleSchedule(nil) }
                    Button("Daily at 2:00 AM") { model.setSimpleSchedule(.daily) }
                    Button("Daily at 12:30 PM") { model.setSimpleSchedule(.daily, hour: 12, minute: 30) }
                    Button("Weekly on Monday morning") { model.setSimpleSchedule(.weekly) }
                }
                .fixedSize()
            }
            Divider()
            ProtectionRow(
                systemImage: "arrow.down.circle",
                tint: model.downloadsGuardEnabled ? .green : .secondary,
                title: "Check new downloads",
                detail: model.downloadsGuardEnabled ? model.downloadsGuardStatus : "Off. Turn on to check files as they're downloaded."
            ) {
                Toggle("Check new downloads", isOn: Binding(
                    get: { model.downloadsGuardEnabled },
                    set: { model.setDownloadsGuard($0) }
                ))
                .labelsHidden()
                .toggleStyle(.switch)
            }
            if model.fullDiskAccessState != .granted {
                Divider()
                ProtectionRow(
                    systemImage: "lock.shield",
                    tint: .secondary,
                    title: "Protected folders",
                    detail: "Mail, Messages and some app data can only be checked with Full Disk Access."
                ) {
                    Button("Learn How") { model.openFullDiskAccessSettings() }
                }
            }
            if !model.quarantineItems.isEmpty {
                Divider()
                ProtectionRow(
                    systemImage: "shippingbox",
                    tint: .secondary,
                    title: "Quarantine",
                    detail: "\(model.quarantineItems.count) item(s) kept safely where they can't run"
                ) {
                    Button("Open") { model.selection = .quarantine }
                }
            }
        }
        .panelBackground(padding: 16)
    }
}

private struct ProtectionRow<Accessory: View>: View {
    var systemImage: String
    var tint: Color
    var title: String
    var detail: String
    @ViewBuilder var accessory: () -> Accessory

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: systemImage)
                .foregroundStyle(tint)
                .frame(width: 24)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .font(.subheadline.weight(.semibold))
                Text(detail)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
            }
            Spacer()
            accessory()
        }
        .padding(.vertical, 8)
    }
}
