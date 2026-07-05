import SwiftUI

struct RootView: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        NavigationSplitView {
            List(selection: $model.selection) {
                Section("ClamAV") {
                    ForEach([SidebarItem.setup, .overview, .scan, .engine, .history, .quarantine, .automation, .diagnostics, .activity]) { item in
                        NavigationLink(value: item) {
                            Label(item.title, systemImage: item.systemImage)
                        }
                    }
                }

                Section("App") {
                    NavigationLink(value: SidebarItem.settings) {
                        Label(SidebarItem.settings.title, systemImage: SidebarItem.settings.systemImage)
                    }
                }
            }
            .navigationTitle("ClamAV Studio")
        } detail: {
            detailView
                .toolbar {
                    ToolbarItemGroup(placement: .primaryAction) {
                        Button {
                            model.refreshInstallation()
                        } label: {
                            Label("Refresh", systemImage: "arrow.clockwise")
                        }
                        .help("Refresh ClamAV status")
                        .disabled(model.workState.isBusy)

                        Button {
                            model.chooseScanTarget()
                        } label: {
                            Label("Target", systemImage: "folder.badge.plus")
                        }
                        .help("Choose scan target")
                        .disabled(model.workState.isBusy)

                        Button {
                            model.startScan()
                        } label: {
                            Label("Scan", systemImage: "play.fill")
                        }
                        .help("Start scan")
                        .disabled(!model.canStartScan)
                    }
                }
        }
        .onAppear {
            model.prepareNotifications()
            model.refreshInstallation()
            model.checkForAppUpdatesOnLaunch()
        }
    }

    @ViewBuilder
    private var detailView: some View {
        switch model.selection ?? .overview {
        case .setup:
            SetupAssistantView()
        case .overview:
            OverviewView()
        case .scan:
            ScanView()
        case .engine:
            EngineUpdateView()
        case .history:
            HistoryView()
        case .quarantine:
            QuarantineView()
        case .automation:
            AutomationView()
        case .diagnostics:
            DiagnosticsView()
        case .activity:
            ActivityView()
        case .settings:
            SettingsView()
        }
    }
}
