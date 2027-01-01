import AppKit
import ClamAVCore
import SwiftUI

/// What the menu bar icon says. Each state has its own shape, so it can be
/// told apart without color.
enum MenuBarState {
    case checking
    case scanning
    case good
    case needsAttention
    case threats

    var image: NSImage {
        switch self {
        case .checking: return Self.symbol("shield")
        case .scanning: return Self.symbol("shield.lefthalf.filled")
        case .good: return Self.symbol("checkmark.shield")
        case .needsAttention: return Self.attentionImage
        case .threats: return Self.threatsImage
        }
    }

    private static let attentionImage = symbol("exclamationmark.shield.fill", color: .systemOrange)
    private static let threatsImage = symbol("xmark.shield.fill", color: .systemRed)

    private static func symbol(_ name: String, color: NSColor? = nil) -> NSImage {
        var configuration = NSImage.SymbolConfiguration(pointSize: 15, weight: .medium)
        if let color {
            configuration = configuration.applying(.init(paletteColors: [.white, color]))
        }
        let image = NSImage(systemSymbolName: name, accessibilityDescription: nil)?
            .withSymbolConfiguration(configuration) ?? NSImage()
        // A template would be recolored to match the menu bar.
        image.isTemplate = color == nil
        return image
    }
}

struct MenuBarStatusIcon: View {
    @ObservedObject var model: AppModel

    var body: some View {
        Image(nsImage: model.menuBarState.image)
            .accessibilityLabel("ClamAV Studio. \(model.menuBarTitle)")
    }
}

struct MenuBarContent: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        if let liveScan = model.liveScan {
            Text("Scanning \(liveScan.title)")
            Text(liveScan.fractionComplete.map { "\(Int($0 * 100))% · \(liveScan.progressText)" } ?? liveScan.progressText)
            Button("Stop Scan") { model.cancelScan() }
        } else {
            Text(model.menuBarTitle)
            if let report = model.latestReport {
                Text("Last scan \(report.endedAt.formatted(.relative(presentation: .named)))")
            }
            if model.definitionReadiness.canScanWithClamAV {
                Text(model.menuBarDefinitionLastUpdatedText)
            }
            menuBarAction
        }

        Divider()

        Group {
            Button("Quick Scan") { start { model.startQuickScan() } }
            Button("Full Scan") { start { model.startFullScan() } }
            Button("Scan Downloads") { start { model.scanDownloadsFolder() } }
            Button("Scan Files or Folders…") { start { model.chooseAndScanItems() } }
        }
        .disabled(!model.canStartQuickScan)

        Divider()

        Toggle("Check New Downloads", isOn: Binding(
            get: { model.downloadsGuardEnabled },
            set: { model.setDownloadsGuard($0) }
        ))
        Button("Update Definitions") { model.updateDefinitions() }
            .disabled(!model.definitionReadiness.canUpdateDefinitions || model.workState.isBusy)

        Divider()

        Button("Open ClamAV Studio") { AppWindows.shared.showMain() }
        SettingsMenuButton()
        Button("About ClamAV Studio") { AppWindows.shared.show(.about, model: model) }

        if let update = model.availableAppUpdate {
            Button("Install Version \(update.displayVersion)…") { model.askToInstall(update) }
                .disabled(!model.canCheckForAppUpdates)
        }

        Divider()

        Button("Quit ClamAV Studio") { NSApp.terminate(nil) }
    }

    /// The one thing that would bring back the tick. Updating definitions is
    /// already further down the menu.
    @ViewBuilder
    private var menuBarAction: some View {
        if model.menuBarState == .threats {
            Button("Review \(model.pendingThreats.count == 1 ? "Threat" : "Threats")…") { showHome() }
        } else if model.menuBarState == .needsAttention {
            if model.setupIsBlocking {
                Button("Finish Setup…") { showHome() }
            } else if model.definitionFreshness != .stale, model.latestReport != nil {
                Button("See What Happened…") { showHome() }
            }
        }
    }

    private func showHome() {
        model.selection = .overview
        AppWindows.shared.showMain()
    }

    /// Scans can ask something first, and that has to appear in front.
    private func start(_ action: () -> Void) {
        NSApp.activate(ignoringOtherApps: true)
        action()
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
