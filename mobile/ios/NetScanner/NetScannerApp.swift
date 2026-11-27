import SwiftUI

@main
struct NetScannerApp: App {
    @StateObject private var appState = AppState()
    @StateObject private var appLock = AppLockController()
    @Environment(\.scenePhase) private var scenePhase

    var body: some Scene {
        WindowGroup {
            Group {
                if appLock.lockEnabled && !appLock.isUnlocked {
                    AppLockView(lock: appLock)
                } else {
                    RootView()
                        .environmentObject(appState)
                }
            }
            .environmentObject(appLock)
            .preferredColorScheme(.dark)
            .onAppear { appLock.onAppear() }
        }
        .onChange(of: scenePhase) { _, phase in
            appLock.scenePhaseChanged(phase)
        }
    }
}
