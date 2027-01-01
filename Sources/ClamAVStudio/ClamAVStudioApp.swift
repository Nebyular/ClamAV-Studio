import AppKit
import ClamAVCore
import SwiftUI

/// Receives files from the Dock icon, Finder's "Open With" and the Services
/// menu, and stops the private scanning engine when the app quits.
final class AppDelegate: NSObject, NSApplicationDelegate {
    weak var model: AppModel?
    private var pendingURLs: [URL] = []

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.servicesProvider = self
        NSUpdateDynamicServices()
    }

    func application(_ application: NSApplication, open urls: [URL]) {
        let files = urls.filter(\.isFileURL)
        guard !files.isEmpty else { return }
        deliver(files, source: "Dock")
    }

    func applicationWillTerminate(_ notification: Notification) {
        MainActor.assumeIsolated {
            model?.shutdown()
        }
    }

    /// Services menu: "Scan with ClamAV Studio" (declared in Info.plist as NSServices).
    @objc func scanFiles(_ pasteboard: NSPasteboard, userData: String?, error: AutoreleasingUnsafeMutablePointer<NSString?>) {
        let urls = (pasteboard.readObjects(forClasses: [NSURL.self], options: [.urlReadingFileURLsOnly: true]) as? [URL]) ?? []
        guard !urls.isEmpty else {
            error.pointee = "No files were selected." as NSString
            return
        }
        deliver(urls, source: "Finder")
    }

    func attach(_ model: AppModel) {
        self.model = model
        if !pendingURLs.isEmpty {
            let urls = pendingURLs
            pendingURLs = []
            deliver(urls, source: "Dock")
        }
    }

    private func deliver(_ urls: [URL], source: String) {
        MainActor.assumeIsolated {
            guard let model else {
                pendingURLs.append(contentsOf: urls)
                return
            }
            NSApp.activate(ignoringOtherApps: true)
            model.scanItems(urls, source: source)
        }
    }
}

@main
struct ClamAVStudioApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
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
                .frame(minWidth: model.interfaceMode == .simple ? 660 : 820, minHeight: 540)
                .onAppear { appDelegate.attach(model) }
        }
        .windowStyle(.titleBar)
        .defaultSize(width: 920, height: 700)
        .commands {
            SidebarCommands()

            CommandGroup(after: .appInfo) {
                Button("Check for Updates…") {
                    model.checkForAppUpdate()
                }
                .disabled(!model.canCheckForAppUpdates)

                Button("See All Releases") {
                    model.openAppUpdateReleasePage()
                }
                .disabled(model.appUpdateReleaseURLToOpen == nil)
            }

            CommandGroup(after: .sidebar) {
                Toggle("Show Advanced Interface", isOn: Binding(
                    get: { model.interfaceMode == .advanced },
                    set: { model.setInterfaceMode($0 ? .advanced : .simple) }
                ))
                .keyboardShortcut("a", modifiers: [.command, .option])
            }

            CommandMenu("Scan") {
                ScanMenuCommands()
                    .environmentObject(model)
            }
        }

        MenuBarExtra {
            MenuBarContent()
                .environmentObject(model)
        } label: {
            MenuBarStatusIcon(
                showsDefinitionAlert: model.menuBarNeedsDefinitionAttention,
                isScanning: model.liveScan != nil,
                accessibilityText: model.menuBarAccessibilityLabel
            )
        }

        Settings {
            SettingsContainerView()
                .environmentObject(model)
                .installsSettingsOpener()
        }
    }
}

private struct ScanMenuCommands: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        Button("Quick Scan") { model.startQuickScan() }
            .keyboardShortcut("1", modifiers: [.command])
            .disabled(!model.canStartQuickScan)
        Button("Full Scan") { model.startFullScan() }
            .keyboardShortcut("2", modifiers: [.command])
            .disabled(!model.canStartQuickScan)
        Button("Scan Downloads") { model.scanDownloadsFolder() }
            .keyboardShortcut("3", modifiers: [.command])
            .disabled(!model.canStartQuickScan)
        Button("Scan Folder…") { model.chooseAndScanItems() }
            .keyboardShortcut("o", modifiers: [.command])
            .disabled(!model.canStartQuickScan)

        Menu("Scan Recent") {
            ForEach(model.recentTargets, id: \.path) { url in
                Button(url.lastPathComponent) { model.scanItems([url], source: "Manual") }
            }
            if !model.recentTargets.isEmpty {
                Divider()
                Button("Clear Menu") {
                    model.recentTargets = []
                    model.saveSettings()
                }
            }
        }
        .disabled(model.recentTargets.isEmpty || !model.canStartQuickScan)

        Divider()

        if model.interfaceMode == .advanced {
            Button("Choose What to Scan…") {
                model.chooseScanTarget()
            }
            .keyboardShortcut("o", modifiers: [.command, .shift])
            .disabled(model.workState.isBusy)

            Button("Start Custom Scan") {
                model.startScan()
            }
            .keyboardShortcut("r", modifiers: [.command])
            .disabled(!model.canStartScan)
        }

        Button("Stop Scan") {
            model.cancelScan()
        }
        .keyboardShortcut(".", modifiers: [.command])
        .disabled(model.workState != .scanning)

        Divider()

        Button("Check ClamAV Again") {
            model.refreshInstallation()
        }
        .keyboardShortcut("r", modifiers: [.command, .shift])
        .disabled(model.workState.isBusy)
    }
}

private struct MenuBarStatusIcon: View {
    let showsDefinitionAlert: Bool
    let isScanning: Bool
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
        if isScanning {
            Image(systemName: "shield.lefthalf.filled.badge.checkmark")
                .font(.system(size: 14, weight: .medium))
                .frame(width: 20, height: 16)
                .accessibilityLabel("ClamAV Studio is scanning")
        } else if showsDefinitionAlert {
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

        Divider()

        if let liveScan = model.liveScan {
            Text("Scanning \(liveScan.title)")
            Text(liveScan.fractionComplete.map { "\(Int($0 * 100))% · \(liveScan.progressText)" } ?? liveScan.progressText)
            Button("Stop Scan") {
                model.cancelScan()
            }
        } else {
            Button("Quick Scan") { model.startQuickScan() }
                .disabled(!model.canStartQuickScan)
            Button("Scan Downloads") { model.scanDownloadsFolder() }
                .disabled(!model.canStartQuickScan)
            Button("Scan Folder…") {
                NSApp.activate(ignoringOtherApps: true)
                model.chooseAndScanItems()
            }
            .disabled(!model.canStartQuickScan)
            Button("Full Scan") { model.startFullScan() }
                .disabled(!model.canStartQuickScan)
            if !model.pendingThreats.isEmpty {
                Button("Review \(counted(model.pendingThreats.count, "Threat"))…") {
                    model.selection = .overview
                    openWindow(id: "main")
                    NSApp.activate(ignoringOtherApps: true)
                }
            }
            if let report = model.latestReport {
                Text("Last scan: \(report.outcome.displayName.lowercased()), \(report.endedAt.formatted(.relative(presentation: .named)))")
            }
        }

        Divider()

        Text(model.menuBarDefinitionLastUpdatedText)

        Button("Update Definitions") {
            model.updateDefinitions()
        }
        .disabled(!model.definitionReadiness.canUpdateDefinitions || model.workState.isBusy)

        Divider()

        Button("Check for Updates…") {
            model.checkForAppUpdate()
        }
        .disabled(!model.canCheckForAppUpdates)

        SettingsMenuButton()

        Button("Quit ClamAV Studio") {
            NSApp.terminate(nil)
        }
    }
}

/// SettingsLink is the only reliable way to open Settings on macOS 14+.
private struct SettingsMenuButton: View {
    var body: some View {
        if #available(macOS 14.0, *) {
            SettingsLink {
                Text("Settings…")
            }
        } else {
            Button("Settings…") {
                SettingsOpener.open()
            }
        }
    }
}
