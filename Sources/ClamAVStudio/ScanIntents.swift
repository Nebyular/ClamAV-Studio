import AppIntents
import ClamAVCore
import Foundation

// Actions for the Shortcuts app. They start the work and finish straight away;
// the result arrives as a notification, like any other scan.

struct QuickScanIntent: AppIntent {
    static let title: LocalizedStringResource = "Start Quick Scan"
    static let description = IntentDescription("Checks the places malware usually lands.")

    @MainActor
    func perform() async throws -> some IntentResult & ProvidesDialog {
        let model = try await IntentSupport.readyModel()
        model.startQuickScan(source: "Shortcut")
        return .result(dialog: "Quick Scan started.")
    }
}

struct ScanFilesIntent: AppIntent {
    static let title: LocalizedStringResource = "Scan Files"
    static let description = IntentDescription("Scans the files or folders you pass in.")

    @Parameter(title: "Files", supportedTypeIdentifiers: ["public.item", "public.folder"])
    var files: [IntentFile]

    static var parameterSummary: some ParameterSummary {
        Summary("Scan \(\.$files) with ClamAV Studio")
    }

    @MainActor
    func perform() async throws -> some IntentResult & ProvidesDialog {
        let urls = files.compactMap(\.fileURL)
        guard !urls.isEmpty else { throw IntentSupport.Problem.noFiles }
        let model = try await IntentSupport.readyModel()
        model.scanItems(urls, source: "Shortcut")
        return .result(dialog: "Scan started.")
    }
}

struct UpdateDefinitionsIntent: AppIntent {
    static let title: LocalizedStringResource = "Update Malware Definitions"
    static let description = IntentDescription("Gets the latest definitions for ClamAV.")

    @MainActor
    func perform() async throws -> some IntentResult & ProvidesDialog {
        let model = try await IntentSupport.readyModel(toScan: false)
        model.updateDefinitions(source: "Shortcut")
        return .result(dialog: "Updating definitions.")
    }
}

struct ClamAVStudioShortcuts: AppShortcutsProvider {
    static var appShortcuts: [AppShortcut] {
        AppShortcut(
            intent: QuickScanIntent(),
            phrases: ["Start a quick scan with \(.applicationName)"],
            shortTitle: "Quick Scan",
            systemImageName: "shield.lefthalf.filled"
        )
        AppShortcut(
            intent: UpdateDefinitionsIntent(),
            phrases: ["Update definitions in \(.applicationName)"],
            shortTitle: "Update Definitions",
            systemImageName: "arrow.clockwise"
        )
    }
}

@MainActor
private enum IntentSupport {
    enum Problem: Error, CustomLocalizedStringResourceConvertible {
        case notRunning
        case noFiles
        case blocked(String)

        var localizedStringResource: LocalizedStringResource {
            switch self {
            case .notRunning: return "ClamAV Studio didn't start in time. Try again."
            case .noFiles: return "There were no files to scan."
            case .blocked(let reason): return "\(reason)"
            }
        }
    }

    /// Shortcuts may have only just opened the app, so give it time to find ClamAV.
    static func readyModel(toScan: Bool = true) async throws -> AppModel {
        for _ in 0..<40 {
            if let model = AppModel.current, model.hasCheckedInstallation, model.workState != .detecting {
                if toScan, let reason = model.startBlockedReason(for: model.presetBackend(), needsTarget: false) {
                    throw Problem.blocked(reason)
                }
                if !toScan, model.workState.isBusy {
                    throw Problem.blocked("Something else is running. Try again when it's done.")
                }
                return model
            }
            try await Task.sleep(nanoseconds: 250_000_000)
        }
        throw Problem.notRunning
    }
}
