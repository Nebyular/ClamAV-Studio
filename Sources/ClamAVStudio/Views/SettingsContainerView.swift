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
        .frame(minWidth: 680, minHeight: 600)
    }
}
