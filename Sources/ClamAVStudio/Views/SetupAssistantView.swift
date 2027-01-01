import SwiftUI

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
                        Text(model.setupNeedsAttention ? "Finish setting up" : "Ready to scan")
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
                        Label("Check Again", systemImage: "arrow.clockwise")
                    }
                    .disabled(model.workState.isBusy)
                    .help("Look for ClamAV again")

                    // First run has this button at the bottom of its sheet.
                    if compact, model.setupNeedsAttention {
                        Button {
                            model.runSetupAssistant()
                        } label: {
                            Label(model.setupPrimaryActionTitle, systemImage: "wrench.and.screwdriver")
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(!model.setupPrimaryActionEnabled)
                        .help("Do the next step")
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
            }
            .padding(.vertical, 4)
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
        }
    }

    private var actionHelp: String {
        switch step.id {
        case .scanner:
            return "Install ClamAV, or open the Homebrew guide"
        case .updater:
            return "Choose freshclam if ClamAV Studio couldn't find it"
        case .definitions:
            return "Download the latest definitions"
        case .daemon:
            return "Set up clamd so clamdscan can use it"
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
        }
    }
}
