import ClamAVCore
import SwiftUI
import UniformTypeIdentifiers

struct RootView: View {
    @EnvironmentObject private var model: AppModel
    @State private var isDropTargeted = false
    @State private var didStart = false

    private var isSimple: Bool { model.interfaceMode == .simple }

    var body: some View {
        Group {
            if isSimple {
                // Simple has one page. History and Quarantine open over it with a back button.
                NavigationStack { detail }
            } else {
                NavigationSplitView {
                    sidebar
                } detail: {
                    detail
                }
            }
        }
        .installsSettingsOpener()
        .onAppear {
            // The window can reopen; start-up work runs once.
            guard !didStart else { return }
            didStart = true
            model.configureNotifications()
            model.refreshInstallation()
            model.reloadReports()
            model.checkForAppUpdatesOnLaunch()
        }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
            // A detected file may have been deleted in Finder meanwhile.
            model.refreshPendingThreats()
        }
        .sheet(isPresented: $model.showsFirstRunAssistant) {
            FirstRunAssistantView()
                .environmentObject(model)
        }
    }

    private var sidebar: some View {
        List(selection: $model.selection) {
            ForEach(SidebarItem.allCases) { item in
                NavigationLink(value: item) {
                    Label(item.title, systemImage: item.systemImage)
                        .badge(badge(for: item))
                }
            }
        }
        .navigationSplitViewColumnWidth(min: 170, ideal: 190, max: 260)
    }

    private var detail: some View {
        page
            .safeAreaInset(edge: .top, spacing: 0) {
                if let message = model.operationError {
                    OperationFailureBanner(
                        message: message,
                        dismissAction: model.dismissFailure
                    )
                }
            }
            .overlay {
                if isDropTargeted {
                    DropOverlay()
                }
            }
            .dropDestination(for: URL.self) { urls, _ in
                let files = urls.filter(\.isFileURL)
                guard !files.isEmpty else { return false }
                model.scanItems(files, source: "Drag and drop")
                return true
            } isTargeted: { isDropTargeted = $0 }
            .toolbar {
                if isSimple, currentPage != .overview {
                    ToolbarItem(placement: .navigation) {
                        Button {
                            model.selection = .overview
                        } label: {
                            Label("Back", systemImage: "chevron.left")
                        }
                        .keyboardShortcut("[", modifiers: [.command])
                        .help("Back to Home")
                    }
                }
                ToolbarItemGroup(placement: .primaryAction) {
                    if isSimple, currentPage == .overview {
                        Button {
                            model.selection = .history
                        } label: {
                            Label("History", systemImage: "clock.arrow.circlepath")
                                .labelStyle(.titleAndIcon)
                        }
                        .help("See past scans")
                    }
                    // Home has its own scan buttons and progress.
                    if currentPage != .overview {
                        ScanToolbarButton()
                    }
                }
            }
    }

    /// Simple has no Scan or Automation page, so those fall back to Home.
    private var currentPage: SidebarItem {
        let selection = model.selection ?? .overview
        return isSimple && (selection == .scan || selection == .automation) ? .overview : selection
    }

    private func badge(for item: SidebarItem) -> Int {
        switch item {
        case .overview:
            return model.pendingThreats.count
        case .quarantine:
            return model.quarantineItems.count
        default:
            return 0
        }
    }

    @ViewBuilder
    private var page: some View {
        switch currentPage {
        case .overview:
            HomeView()
        case .scan:
            ScanView()
        case .history:
            HistoryView()
        case .quarantine:
            QuarantineView()
        case .automation:
            AutomationView()
        }
    }
}

/// One toolbar slot: "Scan" (with a menu of choices) or, while scanning, "Stop" with progress.
struct ScanToolbarButton: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        if let liveScan = model.liveScan {
            Button {
                model.cancelScan()
            } label: {
                HStack(spacing: 6) {
                    if let fraction = liveScan.fractionComplete {
                        ProgressView(value: fraction)
                            .progressViewStyle(.circular)
                            .controlSize(.small)
                    } else {
                        ProgressView()
                            .controlSize(.small)
                    }
                    Text(liveScan.isCancelling ? "Stopping…" : "Stop")
                }
            }
            .help("Stop scanning \(liveScan.title) (⌘.)")
            .disabled(liveScan.isCancelling)
            .accessibilityLabel("Stop scan")
        } else {
            Menu {
                Button("Quick Scan") { model.startQuickScan() }
                Button("Scan Downloads") { model.scanDownloadsFolder() }
                Button("Scan Folder…") { model.chooseAndScanItems() }
                Button("Full Scan") { model.startFullScan() }
                if !model.recentTargets.isEmpty {
                    Divider()
                    Section("Recent") {
                        ForEach(model.recentTargets.prefix(6), id: \.path) { url in
                            Button(url.lastPathComponent) { model.scanItems([url], source: "Manual") }
                        }
                    }
                }
            } label: {
                Label("Quick Scan", systemImage: "magnifyingglass")
                    .labelStyle(.titleAndIcon)
            } primaryAction: {
                model.startQuickScan()
            }
            .menuStyle(.borderedButton)
            .fixedSize()
            .disabled(!model.canStartQuickScan)
            .help(model.canStartQuickScan
                ? "Start a Quick Scan, or use the arrow for other scans"
                : (model.startBlockedReason(for: model.presetBackend(), needsTarget: false) ?? ""))
        }
    }
}

private struct DropOverlay: View {
    var body: some View {
        ZStack {
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .fill(Color.accentColor.opacity(0.08))
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .strokeBorder(Color.accentColor, style: StrokeStyle(lineWidth: 2, dash: [8, 6]))
            Label("Drop to Scan", systemImage: "magnifyingglass")
                .font(.title2.weight(.semibold))
                .foregroundStyle(.tint)
        }
        .padding(16)
        .allowsHitTesting(false)
    }
}
