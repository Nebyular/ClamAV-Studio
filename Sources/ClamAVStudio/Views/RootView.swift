import SwiftUI

struct RootView: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        NavigationSplitView {
            List(selection: $model.selection) {
                Section("ClamAV Studio") {
                    ForEach(SidebarItem.allCases) { item in
                        NavigationLink(value: item) {
                            Label(item.title, systemImage: item.systemImage)
                        }
                    }
                }
            }
            .navigationTitle("ClamAV Studio")
        } detail: {
            detailView
                .safeAreaInset(edge: .top, spacing: 0) {
                    if case .failed(let message) = model.workState {
                        OperationFailureBanner(
                            message: message,
                            dismissAction: model.dismissFailure
                        )
                    }
                }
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
            model.configureNotifications()
            model.refreshInstallation()
            model.reloadReports()
            model.checkForAppUpdatesOnLaunch()
        }
        .sheet(isPresented: $model.showsFirstRunAssistant) {
            FirstRunAssistantView()
                .environmentObject(model)
        }
    }

    @ViewBuilder
    private var detailView: some View {
        switch model.selection ?? .overview {
        case .overview:
            OverviewView()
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
