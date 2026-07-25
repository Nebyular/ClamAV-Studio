import SwiftUI

struct SetupAssistantView: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                SetupAssistantPanel(compact: false)

                if !model.setupTranscript.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                    GroupBox {
                        Text(model.setupTranscript)
                            .font(.caption.monospaced())
                            .textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(.vertical, 4)
                    } label: {
                        FieldLabel(
                            "Setup Output",
                            helpTitle: "Setup Output",
                            helpMessage: "This is the technical log from the last setup action. It is here for troubleshooting if something does not complete."
                        )
                    }
                }
            }
            .padding(24)
            .frame(maxWidth: 980, alignment: .leading)
        }
        .navigationTitle("Setup")
    }
}

struct SetupAssistantPanel: View {
    @EnvironmentObject private var model: AppModel
    var compact: Bool

    var body: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 16) {
                HStack(alignment: .center, spacing: 14) {
                    Image(systemName: "checklist")
                        .font(.system(size: compact ? 30 : 38, weight: .semibold))
                        .symbolRenderingMode(.hierarchical)
                        .foregroundStyle(model.setupNeedsAttention ? .orange : .green)
                        .frame(width: compact ? 38 : 48, height: compact ? 38 : 48)

                    VStack(alignment: .leading, spacing: 6) {
                        Text(model.setupNeedsAttention ? "Setup Needs Attention" : "Setup Complete")
                            .font(compact ? .title3.weight(.semibold) : .title.weight(.semibold))

                        HStack(spacing: 10) {
                            ProgressView(value: model.setupProgress.fraction)
                                .frame(width: compact ? 150 : 220)
                            Text(model.setupProgress.label)
                                .font(.subheadline)
                                .foregroundStyle(.secondary)
                                .monospacedDigit()
                        }
                    }

                    Spacer(minLength: 12)

                    Button {
                        model.refreshInstallation()
                    } label: {
                        Label("Refresh", systemImage: "arrow.clockwise")
                    }
                    .disabled(model.workState.isBusy)
                    .help("Check ClamAV, definitions, daemon status, and the selected target again.")

                    if model.setupNeedsAttention {
                        Button {
                            model.runSetupAssistant()
                        } label: {
                            Label(model.setupPrimaryActionTitle, systemImage: "wrench.and.screwdriver")
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(!model.setupPrimaryActionEnabled)
                        .help("Run the next recommended setup action.")
                    }
                }

                Divider()

                VStack(alignment: .leading, spacing: 0) {
                    ForEach(model.setupSteps) { step in
                        SetupStepRow(step: step)
                        if step.id != model.setupSteps.last?.id {
                            Divider()
                                .padding(.leading, 42)
                        }
                    }
                }

                Divider()

                HStack(spacing: 12) {
                    Image(systemName: model.fullDiskAccessState == .granted ? "checkmark.circle.fill" : "lock.shield")
                        .foregroundStyle(model.fullDiskAccessState == .granted ? .green : .secondary)
                        .frame(width: 28)
                    VStack(alignment: .leading, spacing: 3) {
                        Text("Protected files")
                            .font(.headline)
                        Text(model.fullDiskAccessState.detail)
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    Spacer(minLength: 12)
                    Button {
                        model.checkFullDiskAccess()
                    } label: {
                        Image(systemName: "arrow.clockwise")
                    }
                    .help("Check Full Disk Access again")
                    if model.fullDiskAccessState != .granted {
                        Button {
                            model.openFullDiskAccessSettings()
                        } label: {
                            Label("Open Settings", systemImage: "gearshape")
                        }
                    }
                }
                .padding(.vertical, 6)
            }
            .padding(.vertical, 4)
        } label: {
            FieldLabel(
                "Setup Assistant",
                helpTitle: "Setup Assistant",
                helpMessage: "This checks the pieces needed for a safe scan: the scanner app, updater, definitions, optional daemon mode, and the target you want to scan."
            )
        }
    }
}

private struct SetupStepRow: View {
    @EnvironmentObject private var model: AppModel
    var step: SetupStep

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: step.state.systemImage)
                .foregroundStyle(stateColor)
                .frame(width: 28)

            Image(systemName: step.systemImage)
                .foregroundStyle(.secondary)
                .frame(width: 22)

            VStack(alignment: .leading, spacing: 3) {
                Text(step.title)
                    .font(.headline)

                Text(step.detail)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .textSelection(.enabled)
            }

            Spacer(minLength: 12)

            if let actionTitle = step.actionTitle {
                Button {
                    runAction()
                } label: {
                    Label(actionTitle, systemImage: actionImage)
                }
                .disabled(model.workState.isBusy)
                .help(actionHelp)
            }
        }
        .padding(.vertical, 10)
    }

    private var stateColor: Color {
        switch step.state {
        case .complete:
            return .green
        case .actionNeeded:
            return .orange
        case .blocked:
            return .red
        }
    }

    private var actionImage: String {
        switch step.id {
        case .scanner:
            return model.canInstallClamAV ? "arrow.down.app" : "arrow.up.forward.app"
        case .updater:
            return "ellipsis.circle"
        case .definitions:
            return "arrow.triangle.2.circlepath"
        case .daemon:
            return "wrench.and.screwdriver"
        case .target:
            return "folder.badge.plus"
        }
    }

    private var actionHelp: String {
        switch step.id {
        case .scanner:
            return "Install ClamAV or open the official Homebrew setup guide."
        case .updater:
            return "Choose the freshclam updater if automatic detection missed it."
        case .definitions:
            return "Download or refresh ClamAV malware definitions."
        case .daemon:
            return "Prepare daemon mode so clamdscan can talk to clamd."
        case .target:
            return "Choose the file or folder to scan."
        }
    }

    private func runAction() {
        switch step.id {
        case .scanner:
            model.canInstallClamAV ? model.installClamAVWithHomebrew() : model.openHomebrewInstallGuide()
        case .updater:
            model.chooseUpdaterExecutable()
        case .definitions:
            model.updateDefinitions()
        case .daemon:
            model.setupDaemon()
        case .target:
            model.chooseScanTarget()
        }
    }
}
