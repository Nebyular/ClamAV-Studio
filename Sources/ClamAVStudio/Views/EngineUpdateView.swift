import ClamAVCore
import SwiftUI

struct EngineUpdateView: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                GroupBox {
                    VStack(alignment: .leading, spacing: 14) {
                        if model.engineUpdatePlans.isEmpty {
                            EmptyStateView(
                                systemImage: "shippingbox",
                                title: "No Package Manager Detected",
                                detail: "Homebrew or MacPorts is required for engine updates."
                            )
                            .frame(maxWidth: .infinity, minHeight: 180)
                        } else {
                            FieldLabel(
                                "Manager",
                                helpTitle: "Package Manager",
                                helpMessage: "Homebrew or MacPorts installed ClamAV, so the app uses the same tool to check for engine updates."
                            )

                            Picker("", selection: Binding(
                                get: { model.selectedEnginePackageManager ?? model.engineUpdatePlans.first?.packageManager.kind },
                                set: { model.selectedEnginePackageManager = $0 }
                            )) {
                                ForEach(model.engineUpdatePlans) { plan in
                                    Text(plan.packageManager.kind.displayName).tag(Optional(plan.packageManager.kind))
                                }
                            }
                            .pickerStyle(.segmented)

                            if let plan = model.selectedEngineUpdatePlan {
                                CommandPreview(
                                    title: "Preview",
                                    command: plan.previewCommand,
                                    detail: "Checks whether a newer ClamAV engine is available. It does not install anything."
                                )
                                CommandPreview(
                                    title: "Update",
                                    command: plan.updateCommand,
                                    detail: "Installs the newer ClamAV engine through the selected package manager."
                                )
                            }

                            HStack {
                                Button {
                                    model.previewEngineUpdate()
                                } label: {
                                    Label("Preview", systemImage: "doc.text.magnifyingglass")
                                }
                                .help("Check whether a ClamAV engine update is available without installing it.")
                                .disabled(model.workState.isBusy)

                                Spacer()

                                Button {
                                    model.runEngineUpdate()
                                } label: {
                                    Label("Update Engine", systemImage: "arrow.down.app")
                                }
                                .buttonStyle(.borderedProminent)
                                .disabled(model.workState.isBusy)
                                .help("Install the ClamAV engine update using the selected package manager.")
                            }
                        }
                    }
                    .padding(.vertical, 4)
                } label: {
                    FieldLabel(
                        "Package Manager",
                        helpTitle: "Engine Updates",
                        helpMessage: "The engine is the ClamAV scanning program itself. Definitions are the malware database. Keep both current, but definitions usually update more often."
                    )
                }

                TranscriptBox(
                    title: "Preview Output",
                    helpMessage: "Shows the result of the update check. No changes are installed during preview.",
                    text: model.enginePreviewTranscript
                )
                TranscriptBox(
                    title: "Update Output",
                    helpMessage: "Shows what happened when the package manager installed or attempted to install the engine update.",
                    text: model.engineUpdateTranscript
                )
            }
            .padding(24)
            .frame(maxWidth: 980, alignment: .leading)
        }
        .navigationTitle("Engine")
    }
}

private struct CommandPreview: View {
    var title: String
    var command: String
    var detail: String

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 6) {
                Text(title)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                HelpButton(title: title, message: detail)
            }
            Text(command)
                .font(.caption.monospaced())
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}

private struct TranscriptBox: View {
    var title: String
    var helpMessage: String
    var text: String

    var body: some View {
        GroupBox {
            if text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                EmptyStateView(
                    systemImage: "terminal",
                    title: "No Output",
                    detail: "Command output will appear here."
                )
                .frame(maxWidth: .infinity, minHeight: 120)
            } else {
                Text(text)
                    .font(.caption.monospaced())
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.vertical, 4)
            }
        } label: {
            FieldLabel(title, helpTitle: title, helpMessage: helpMessage)
        }
    }
}
