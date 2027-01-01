import ClamAVCore
import SwiftUI

/// Checks for and installs new ClamAV versions through Homebrew or MacPorts.
struct EngineUpdateSection: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        Section {
            if model.engineUpdatePlans.isEmpty {
                Text("ClamAV wasn't installed with Homebrew or MacPorts, so update it the way you installed it.")
                    .foregroundStyle(.secondary)
            } else {
                if model.engineUpdatePlans.count > 1 {
                    Picker("Update with", selection: Binding(
                        get: { model.selectedEnginePackageManager ?? model.engineUpdatePlans.first?.packageManager.kind },
                        set: { model.selectedEnginePackageManager = $0 }
                    )) {
                        ForEach(model.engineUpdatePlans) { plan in
                            Text(plan.packageManager.kind.displayName).tag(Optional(plan.packageManager.kind))
                        }
                    }
                }

                if let plan = model.selectedEngineUpdatePlan {
                    LabeledContent("Installed", value: model.installation.versionDescription ?? "Unknown version")
                    HStack {
                        Button("Check for Update") { model.previewEngineUpdate() }
                            .help("Runs \(plan.previewCommand)")
                        Button("Update ClamAV") { model.runEngineUpdate() }
                            .help("Runs \(plan.updateCommand)")
                        if model.workState.isBusy {
                            ProgressView().controlSize(.small)
                        }
                    }
                    .disabled(model.workState.isBusy)
                }

                CommandOutput(title: "Update check", text: model.enginePreviewTranscript)
                CommandOutput(title: "Update", text: model.engineUpdateTranscript)
            }
        } header: {
            Text("ClamAV")
        } footer: {
            Text("This updates the scanner itself. Malware definitions update separately, and more often.")
                .font(.caption)
                .foregroundStyle(.secondary)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}

/// What a command printed. Hidden until there is something to show.
private struct CommandOutput: View {
    var title: String
    var text: String

    var body: some View {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmed.isEmpty {
            VStack(alignment: .leading, spacing: 4) {
                Text(title)
                    .font(.subheadline.weight(.medium))
                ScrollView {
                    Text(trimmed)
                        .font(.caption.monospaced())
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                .frame(maxHeight: 180)
            }
        }
    }
}
