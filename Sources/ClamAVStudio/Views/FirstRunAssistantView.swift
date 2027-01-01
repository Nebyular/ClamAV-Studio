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
                    Text("ClamAV Studio needs the ClamAV scanner and its malware definitions before your first scan.")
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
                            Text("Which view would you like?")
                                .font(.headline)
                            Picker("Interface", selection: Binding(
                                get: { model.interfaceMode },
                                set: { model.setInterfaceMode($0) }
                            )) {
                                Text("Simple: one page with the scan buttons and your results").tag(InterfaceMode.simple)
                                Text("Advanced: adds engines, custom schedules and diagnostics").tag(InterfaceMode.advanced)
                            }
                            .pickerStyle(.radioGroup)
                            .labelsHidden()
                            Text("You can switch later from the View menu or Settings.")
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
                                    Text("Notifications")
                                        .font(.headline)
                                    Text("Hear about threats and finished scans when the window is closed.")
                                        .font(.subheadline)
                                        .foregroundStyle(.secondary)
                                }
                                Spacer()
                                Button {
                                    model.enableNotifications()
                                } label: {
                                    Text("Turn On")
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
                Button("Not Now") {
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
                        Text("Get Started")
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
