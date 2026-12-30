import SwiftUI

struct FirstRunAssistantView: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        VStack(spacing: 0) {
            HStack(alignment: .center, spacing: 16) {
                Image(systemName: model.setupNeedsAttention
                    ? "wrench.and.screwdriver.fill"
                    : "checkmark.shield.fill")
                    .font(.system(size: 42, weight: .semibold))
                    .symbolRenderingMode(.hierarchical)
                    .foregroundStyle(model.setupNeedsAttention ? Color.orange : Color.green)
                    .frame(width: 54, height: 54)

                VStack(alignment: .leading, spacing: 4) {
                    Text("Set Up ClamAV Studio")
                        .font(.title.weight(.semibold))
                    Text("The scanner, malware definitions, and a target must be ready before the first trustworthy scan.")
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Spacer()
            }
            .padding(24)

            Divider()

            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    if let message = model.operationError {
                        OperationFailureBanner(
                            message: message,
                            dismissAction: model.dismissFailure
                        )
                    }

                    GroupBox {
                        VStack(alignment: .leading, spacing: 10) {
                            Text("How do you want to use ClamAV Studio?")
                                .font(.headline)
                            Picker("Interface", selection: Binding(
                                get: { model.interfaceMode },
                                set: { model.setInterfaceMode($0) }
                            )) {
                                Text("Keep it simple: three scan buttons and plain-language results").tag(InterfaceMode.simple)
                                Text("Show me everything: engines, profiles, schedules and diagnostics").tag(InterfaceMode.advanced)
                            }
                            .pickerStyle(.radioGroup)
                            .labelsHidden()
                            Text("You can switch any time from the View menu or Settings.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        .padding(.vertical, 4)
                    }

                    SetupAssistantPanel(compact: false)

                    if model.notificationPermission == .notDetermined {
                        GroupBox {
                            HStack(spacing: 12) {
                                Image(systemName: "bell.badge")
                                    .font(.title2)
                                    .foregroundStyle(.secondary)
                                    .frame(width: 30)
                                VStack(alignment: .leading, spacing: 3) {
                                    Text("Scan result alerts")
                                        .font(.headline)
                                    Text("Optional notifications can report malware, incomplete scans, completed scans, and definition updates.")
                                        .font(.subheadline)
                                        .foregroundStyle(.secondary)
                                }
                                Spacer()
                                Button {
                                    model.enableNotifications()
                                } label: {
                                    Label("Enable", systemImage: "bell.badge")
                                }
                            }
                            .padding(.vertical, 4)
                        }
                    }
                }
                .padding(24)
            }

            Divider()

            HStack {
                Button("Continue Later") {
                    model.postponeFirstRun()
                }
                .keyboardShortcut(.cancelAction)

                Spacer()

                if model.setupNeedsAttention {
                    Button {
                        model.runSetupAssistant()
                    } label: {
                        Label(model.setupPrimaryActionTitle, systemImage: "wrench.and.screwdriver")
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(!model.setupPrimaryActionEnabled)
                } else {
                    Button {
                        model.completeFirstRun()
                    } label: {
                        Label("Start Using ClamAV Studio", systemImage: "checkmark")
                    }
                    .buttonStyle(.borderedProminent)
                    .keyboardShortcut(.defaultAction)
                }
            }
            .padding(18)
        }
        .frame(minWidth: 720, minHeight: 620)
    }
}
