import ClamAVCore
import SwiftUI
import UniformTypeIdentifiers

struct RootView: View {
    @EnvironmentObject private var model: AppModel
    @State private var isDropTargeted = false
    @State private var didStart = false

    var body: some View {
        NavigationSplitView {
            List(selection: $model.selection) {
                Section("ClamAV Studio") {
                    ForEach(sidebarItems) { item in
                        NavigationLink(value: item) {
                            Label(item.title, systemImage: item.systemImage)
                                .badge(badge(for: item))
                        }
                    }
                }
                if model.interfaceMode == .advanced, !model.recentTargets.isEmpty {
                    Section("Recent") {
                        ForEach(model.recentTargets.prefix(5), id: \.path) { url in
                            Button {
                                model.scanItems([url], source: "Manual")
                            } label: {
                                Label(url.lastPathComponent, systemImage: "clock")
                            }
                            .buttonStyle(.plain)
                            .help("Scan \(url.path)")
                            .disabled(!model.canStartQuickScan)
                        }
                    }
                }
            }
            .navigationTitle("ClamAV Studio")
            .navigationSplitViewColumnWidth(min: 190, ideal: 210, max: 280)
        } detail: {
            detailView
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
                    ToolbarItemGroup(placement: .primaryAction) {
                        if model.interfaceMode == .advanced {
                            Button {
                                model.refreshInstallation()
                            } label: {
                                Label("Refresh", systemImage: "arrow.clockwise")
                            }
                            .help("Check ClamAV again")
                            .disabled(model.workState.isBusy)
                        }

                        ScanToolbarButton()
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
        .onChange(of: model.interfaceMode) { _ in
            if let selection = model.selection, !sidebarItems.contains(selection) {
                model.selection = .overview
            }
        }
        .sheet(isPresented: $model.showsFirstRunAssistant) {
            FirstRunAssistantView()
                .environmentObject(model)
        }
    }

    private var sidebarItems: [SidebarItem] {
        switch model.interfaceMode {
        case .simple:
            var items: [SidebarItem] = [.overview, .history]
            if !model.quarantineItems.isEmpty || model.selection == .quarantine {
                items.append(.quarantine)
            }
            return items
        case .advanced:
            return SidebarItem.allCases
        }
    }

    private func badge(for item: SidebarItem) -> Int {
        switch item {
        case .quarantine:
            return model.quarantineItems.count
        case .overview:
            return model.latestReport?.unreviewedMalwareFindings.filter {
                !model.quarantinedOriginalPaths.contains($0.filePath)
            }.count ?? 0
        default:
            return 0
        }
    }

    @ViewBuilder
    private var detailView: some View {
        switch model.selection ?? .overview {
        case .overview:
            if model.interfaceMode == .simple {
                SimpleHomeView()
            } else {
                OverviewView()
            }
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
                if model.interfaceMode == .advanced, let target = model.scanTarget {
                    Divider()
                    Button("Scan \(target.lastPathComponent) with \(model.resolvedBackend(model.effectiveBackend).displayName)") {
                        model.startScan()
                    }
                    .disabled(!model.canStartScan)
                }
                if !model.recentTargets.isEmpty {
                    Divider()
                    Section("Recent") {
                        ForEach(model.recentTargets.prefix(6), id: \.path) { url in
                            Button(url.lastPathComponent) { model.scanItems([url], source: "Manual") }
                        }
                    }
                }
            } label: {
                Label("Scan", systemImage: "magnifyingglass")
                    .labelStyle(.titleAndIcon)
            } primaryAction: {
                model.startQuickScan()
            }
            .menuStyle(.borderedButton)
            .fixedSize()
            .disabled(!model.canStartQuickScan)
            .help(model.canStartQuickScan
                ? "Click for a Quick Scan, or hold for more choices"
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
