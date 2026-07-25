import AppKit
import SwiftUI

@main
struct ClamAVStudioApp: App {
    @StateObject private var model = AppModel()
    private let scheduledNotification: ScheduledNotificationPayload?

    init() {
        let payload = ScheduledNotificationPayload(arguments: CommandLine.arguments)
        scheduledNotification = payload

        if let payload {
            // Notification-only launches stay out of the Dock, deliver once, and
            // exit without creating the normal app windows or starting app work.
            Task { @MainActor in
                NSApplication.shared.setActivationPolicy(.prohibited)
                try? await Task.sleep(nanoseconds: 100_000_000)
                let error = await ScheduledNotificationRelay.deliver(payload)
                if let error {
                    fputs("Notification delivery failed: \(error)\n", stderr)
                    fflush(stderr)
                    exit(1)
                }
                exit(0)
            }
        }
    }

    var body: some Scene {
        Window("ClamAV Studio", id: "main") {
            RootView()
                .environmentObject(model)
                .frame(minWidth: 860, minHeight: 620)
        }
        .windowStyle(.titleBar)
        .defaultSize(width: 920, height: 700)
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
                .disabled(model.workState.isBusy)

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
                .disabled(model.workState.isBusy)
            }
        }

        MenuBarExtra {
            MenuBarContent()
                .environmentObject(model)
        } label: {
            MenuBarStatusIcon(
                showsDefinitionAlert: model.menuBarNeedsDefinitionAttention,
                accessibilityText: model.menuBarAccessibilityLabel
            )
        }

        Settings {
            SettingsContainerView()
                .environmentObject(model)
        }
    }
}

private struct MenuBarStatusIcon: View {
    let showsDefinitionAlert: Bool
    let accessibilityText: String

    private static let attentionImage: NSImage = {
        let size = NSSize(width: 20, height: 18)
        let image = NSImage(size: size, flipped: false) { _ in
            guard let shield = NSImage(
                systemSymbolName: "shield.fill",
                accessibilityDescription: nil
            ) else {
                return false
            }

            let symbolConfiguration = NSImage.SymbolConfiguration(
                pointSize: 14,
                weight: .medium
            ).applying(
                NSImage.SymbolConfiguration(hierarchicalColor: .labelColor)
            )
            let configuredShield = shield.withSymbolConfiguration(symbolConfiguration) ?? shield
            configuredShield.draw(in: NSRect(x: 1, y: 1, width: 16, height: 16))

            NSColor.systemRed.setFill()
            NSBezierPath(ovalIn: NSRect(x: 14, y: 11, width: 6, height: 6)).fill()
            return true
        }

        // Menu bar template images are recolored as one unit. Preserve the
        // original rendering so the freshness badge remains visibly red.
        image.isTemplate = false
        return image
    }()

    @ViewBuilder
    var body: some View {
        if showsDefinitionAlert {
            Image(nsImage: Self.attentionImage)
                .renderingMode(.original)
                .accessibilityLabel(accessibilityText)
        } else {
            Image(systemName: "shield.fill")
                .font(.system(size: 14, weight: .medium))
                .frame(width: 20, height: 16)
                .accessibilityLabel(accessibilityText)
        }
    }
}

private struct MenuBarContent: View {
    @EnvironmentObject private var model: AppModel
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        Button("Open ClamAV Studio") {
            openWindow(id: "main")
            NSApp.activate(ignoringOtherApps: true)
        }

        Button("Choose Scan Target...") {
            model.chooseScanTarget()
        }
        .disabled(model.workState.isBusy)

        Button("Start Scan") {
            model.startScan()
        }
        .disabled(!model.canStartScan)

        Button("Cancel Scan") {
            model.cancelScan()
        }
        .disabled(model.workState != .scanning)

        Divider()

        Text(model.menuBarDefinitionLastUpdatedText)

        Button("Update Definitions") {
            model.updateDefinitions()
        }
        .disabled(!model.definitionReadiness.canUpdateDefinitions || model.workState.isBusy)

        Divider()

        Button("Check for Updates...") {
            model.checkForAppUpdate()
        }
        .disabled(!model.canCheckForAppUpdates)

        Divider()

        Button("Settings...") {
            NSApp.sendAction(Selector(("showSettingsWindow:")), to: nil, from: nil)
        }

        Button("Quit ClamAV Studio") {
            NSApp.terminate(nil)
        }
    }
}
