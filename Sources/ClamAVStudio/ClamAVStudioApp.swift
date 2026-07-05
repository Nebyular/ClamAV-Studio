import SwiftUI

@main
struct ClamAVStudioApp: App {
    @StateObject private var model = AppModel()

    var body: some Scene {
        WindowGroup {
            RootView()
                .environmentObject(model)
                .frame(minWidth: 980, minHeight: 680)
        }
        .windowStyle(.titleBar)
        .commands {
            SidebarCommands()

            CommandGroup(after: .appInfo) {
                Button("Check for Updates...") {
                    model.checkForAppUpdate()
                }
                .disabled(!model.canCheckForAppUpdates)

                Button("Open GitHub Releases") {
                    model.openAppUpdateReleasePage()
                }
                .disabled(model.appUpdateReleaseURLToOpen == nil)
            }

            CommandMenu("Scan") {
                Button("Choose Scan Target...") {
                    model.chooseScanTarget()
                }
                .keyboardShortcut("o", modifiers: [.command, .shift])

                Button("Start Scan") {
                    model.startScan()
                }
                .keyboardShortcut("r", modifiers: [.command])
                .disabled(!model.canStartScan)

                Button("Cancel Scan") {
                    model.cancelScan()
                }
                .keyboardShortcut(".", modifiers: [.command])
                .disabled(model.workState != .scanning)

                Divider()

                Button("Refresh ClamAV Status") {
                    model.refreshInstallation()
                }
                .keyboardShortcut("r", modifiers: [.command, .shift])
            }
        }

        MenuBarExtra("ClamAV Studio", systemImage: "shield") {
            Button("Choose Scan Target...") {
                model.chooseScanTarget()
            }

            Button("Start Scan") {
                model.startScan()
            }
            .disabled(!model.canStartScan)

            Button("Cancel Scan") {
                model.cancelScan()
            }
            .disabled(model.workState != .scanning)

            Divider()

            Button("Update Definitions") {
                model.updateDefinitions()
            }
            .disabled(!model.definitionReadiness.canUpdateDefinitions || model.workState.isBusy)

            Button("Refresh Status") {
                model.refreshInstallation()
            }
            .disabled(model.workState.isBusy)

            Divider()

            Button("Check for Updates...") {
                model.checkForAppUpdate()
            }
            .disabled(!model.canCheckForAppUpdates)
        }

        Settings {
            SettingsView()
                .environmentObject(model)
                .frame(width: 560)
        }
    }
}
