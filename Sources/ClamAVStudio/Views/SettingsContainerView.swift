import SwiftUI

/// Simple shows two tabs. Advanced adds scanning, engine and diagnostics.
struct SettingsContainerView: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        TabView {
            GeneralSettingsView()
                .tabItem { Label("General", systemImage: "gearshape") }

            if model.interfaceMode == .advanced {
                ScanningSettingsView()
                    .tabItem { Label("Scanning", systemImage: "magnifyingglass") }
            }

            NotificationSettingsView()
                .tabItem { Label("Notifications", systemImage: "bell.badge") }

            if model.interfaceMode == .advanced {
                EngineSettingsView()
                    .tabItem { Label("Engine", systemImage: "shippingbox") }

                DiagnosticsView()
                    .tabItem { Label("Diagnostics", systemImage: "stethoscope") }
            }
        }
        .safeAreaInset(edge: .top, spacing: 0) {
            // Failures from Settings actions must be visible here too; the
            // main window may be closed.
            if let message = model.operationError {
                OperationFailureBanner(message: message, dismissAction: model.dismissFailure)
            }
        }
        .frame(minWidth: 620, minHeight: 520)
    }
}
