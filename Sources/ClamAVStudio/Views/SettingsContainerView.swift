import SwiftUI

struct SettingsContainerView: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        TabView {
            SettingsView()
                .tabItem {
                    Label("General", systemImage: "gearshape")
                }

            EngineUpdateView()
                .tabItem {
                    Label("Engine", systemImage: "arrow.down.app")
                }

            DiagnosticsView()
                .tabItem {
                    Label("Diagnostics", systemImage: "stethoscope")
                }

            ActivityView()
                .tabItem {
                    Label("Activity", systemImage: "list.bullet.rectangle")
                }
        }
        .environmentObject(model)
        .safeAreaInset(edge: .top, spacing: 0) {
            // Failures from Engine, Diagnostics and other Settings actions
            // must be visible here too; the main window may be closed.
            if let message = model.operationError {
                OperationFailureBanner(message: message, dismissAction: model.dismissFailure)
            }
        }
        .frame(minWidth: 680, minHeight: 600)
    }
}
