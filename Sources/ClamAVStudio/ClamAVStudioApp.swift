import AppKit
import ClamAVCore
import SwiftUI

/// Receives files from the Dock icon, Finder's "Open With" and the Services
/// menu, and stops the private scanning engine when the app quits.
final class AppDelegate: NSObject, NSApplicationDelegate {
    weak var model: AppModel?
    private var pendingURLs: [URL] = []
    private var openedAtLogin = false

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.servicesProvider = self
        NSUpdateDynamicServices()

        let event = NSAppleEventManager.shared().currentAppleEvent
        let reason = event?.paramDescriptor(forKeyword: keyAEPropData)
        openedAtLogin = event?.eventID == kAEOpenApplication
            && (reason?.enumCodeValue == keyAELaunchedAsLogInItem || reason?.typeCodeValue == keyAELaunchedAsLogInItem)
        MainActor.assumeIsolated { hideWindowIfOpenedAtLogin() }
    }

    /// Clicking the Dock icon, or opening the app again, brings the window back.
    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows: Bool) -> Bool {
        MainActor.assumeIsolated { AppWindows.shared.showMain() }
        return false
    }

    /// The app keeps working from the menu bar.
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        false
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

    /// The window can appear before or after launching finishes, so both call this.
    @MainActor
    private func hideWindowIfOpenedAtLogin() {
        guard openedAtLogin, let model else { return }
        openedAtLogin = false
        // First-time setup still needs its window.
        guard !model.showsFirstRunAssistant else { return }
        DispatchQueue.main.async { AppWindows.closeMain() }
    }

    @MainActor
    func attach(_ model: AppModel) {
        self.model = model
        hideWindowIfOpenedAtLogin()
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
            AppWindows.shared.showMain()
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

            CommandGroup(replacing: .appInfo) {
                Button("About ClamAV Studio") {
                    AppWindows.shared.show(.about, model: model)
                }
            }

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
            MenuBarStatusIcon(model: model)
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
