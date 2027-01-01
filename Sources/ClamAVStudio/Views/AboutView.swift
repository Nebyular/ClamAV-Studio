import AppKit
import SwiftUI

/// Name, version and licence details, read from the app bundle.
enum AppMetadata {
    static var version: String { info("CFBundleShortVersionString") ?? "development build" }
    static var build: String { info("CFBundleVersion") ?? "0" }

    static var icon: NSImage {
        if let name = info("CFBundleIconFile"),
           let url = Bundle.main.url(forResource: name, withExtension: "icns"),
           let image = NSImage(contentsOf: url) {
            return image
        }
        return NSApplication.shared.applicationIconImage
    }

    static var licenseText: String {
        ["NOTICE", "LICENSE"]
            .compactMap { Bundle.main.url(forResource: $0, withExtension: "txt") }
            .compactMap { try? String(contentsOf: $0, encoding: .utf8) }
            .joined(separator: "\n\n\n")
    }

    private static func info(_ key: String) -> String? {
        Bundle.main.object(forInfoDictionaryKey: key) as? String
    }
}

struct AboutView: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        VStack(spacing: 14) {
            Image(nsImage: AppMetadata.icon)
                .resizable()
                .frame(width: 96, height: 96)
                .accessibilityHidden(true)

            VStack(spacing: 5) {
                Text("ClamAV Studio")
                    .font(.system(size: 30, weight: .semibold, design: .rounded))
                Text("Malware scanning for your Mac, using ClamAV.")
                    .foregroundStyle(.secondary)
                Text("Version \(AppMetadata.version) (\(AppMetadata.build))")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)
            }

            Divider().padding(.vertical, 3)

            VStack(spacing: 5) {
                Text("Developed by Jack Ford")
                    .font(.headline)
                Text("Open source under the Apache License 2.0")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }

            Button("Read Apache License…") { AppWindows.shared.show(.license, model: model) }
                .buttonStyle(.borderedProminent)
                .controlSize(.large)

            Text("Independent software, not affiliated with Cisco. ClamAV is a trademark of Cisco Systems, Inc.\n© 2026 Jack Ford")
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
        .multilineTextAlignment(.center)
        .padding(28)
        .frame(width: 370)
        .background(Color(nsColor: .windowBackgroundColor))
    }
}

struct LicenseView: View {
    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack(spacing: 12) {
                Image(nsImage: AppMetadata.icon)
                    .resizable()
                    .frame(width: 44, height: 44)
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Apache License 2.0")
                        .font(.title2.weight(.semibold))
                    Text("ClamAV Studio · Developed by Jack Ford")
                        .foregroundStyle(.secondary)
                }
            }
            Divider()
            ScrollView {
                // Its indentation is part of the layout, so keep it as written.
                Text(AppMetadata.licenseText)
                    .font(.system(size: 11, design: .monospaced))
                    .lineSpacing(2)
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        .padding(24)
        .frame(width: 640, height: 540)
        .background(Color(nsColor: .windowBackgroundColor))
    }
}

/// Shown while an update the user agreed to is being installed.
struct UpdateProgressView: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        HStack(spacing: 16) {
            Image(nsImage: AppMetadata.icon)
                .resizable()
                .frame(width: 52, height: 52)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 8) {
                Text("Updating ClamAV Studio").font(.headline)
                ProgressView().progressViewStyle(.linear)
                Text(model.appUpdateStatus)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
        }
        .padding(20)
        .frame(width: 420)
    }
}

/// Small windows opened only from a menu or a button.
@MainActor
final class AppWindows {
    enum ID: String {
        case about = "About ClamAV Studio"
        case license = "Apache License"
        case update = "Software Update"
    }

    static let shared = AppWindows()
    /// Set once the main window has appeared, because only SwiftUI can reopen it.
    var openMain: () -> Void = {}
    private var windows: [ID: NSWindow] = [:]

    func showMain() {
        openMain()
        NSApp.activate(ignoringOtherApps: true)
    }

    /// SwiftUI names the window after its scene, "main".
    static func closeMain() {
        NSApp.windows.first { $0.identifier?.rawValue.hasPrefix("main") == true }?.close()
    }

    func show(_ id: ID, model: AppModel) {
        let window = windows[id] ?? makeWindow(id, model: model)
        windows[id] = window
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    func close(_ id: ID) {
        windows[id]?.close()
    }

    private func makeWindow(_ id: ID, model: AppModel) -> NSWindow {
        let content: AnyView
        switch id {
        case .about: content = AnyView(AboutView().environmentObject(model))
        case .license: content = AnyView(LicenseView())
        case .update: content = AnyView(UpdateProgressView().environmentObject(model))
        }
        let host = NSHostingController(rootView: content)
        let window = NSWindow(contentRect: .zero, styleMask: [.titled, .closable], backing: .buffered, defer: false)
        window.title = id.rawValue
        window.isReleasedWhenClosed = false
        window.isRestorable = false
        window.contentViewController = host
        window.setContentSize(host.view.fittingSize)
        window.center()
        return window
    }
}
