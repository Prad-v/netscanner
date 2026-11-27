import SwiftUI

struct RootView: View {
    @EnvironmentObject private var state: AppState

    var body: some View {
        Group {
            if state.isConfigured {
                TabView {
                    DashboardView()
                        .tabItem { Label("Home", systemImage: "house.fill") }
                    DeviceListView()
                        .tabItem { Label("Devices", systemImage: "laptopcomputer.and.iphone") }
                    HealthView()
                        .tabItem { Label("Health", systemImage: "heart.text.square") }
                    TimelineView()
                        .tabItem { Label("Timeline", systemImage: "list.bullet.rectangle") }
                    ScanHistoryView()
                        .tabItem { Label("Scans", systemImage: "clock.arrow.circlepath") }
                    SettingsView()
                        .tabItem { Label("Settings", systemImage: "gearshape.fill") }
                }
                .tint(Theme.accent)
                .task { await state.refresh() }
            } else {
                LoginView()
            }
        }
        .preferredColorScheme(.dark)
        .background(Theme.bg.ignoresSafeArea())
    }
}
