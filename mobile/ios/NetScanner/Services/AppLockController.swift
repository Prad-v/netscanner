import Foundation
import SwiftUI

@MainActor
final class AppLockController: ObservableObject {
    @Published var isUnlocked = false
    @Published var isBusy = false
    @Published var errorMessage = ""
    @Published var preferredMethod: AppUnlockMethod = AppLockStore.preferredMethod
    @Published var lockEnabled: Bool = AppLockStore.isLockEnabled

    private var backgroundedAt: Date?

    var biometryLabel: String { LocalAuthService.biometryLabel }

    var googleConfigured: Bool { GoogleSignInService.isConfigured }

    func onAppear() {
        preferredMethod = AppLockStore.preferredMethod
        lockEnabled = AppLockStore.isLockEnabled
        if !lockEnabled {
            isUnlocked = true
        }
    }

    func scenePhaseChanged(_ phase: ScenePhase) {
        guard lockEnabled else {
            isUnlocked = true
            return
        }
        switch phase {
        case .background, .inactive:
            if backgroundedAt == nil { backgroundedAt = Date() }
        case .active:
            if let start = backgroundedAt {
                let elapsed = Date().timeIntervalSince(start)
                if elapsed >= AppLockStore.relockAfterSeconds {
                    isUnlocked = false
                    errorMessage = ""
                }
            }
            backgroundedAt = nil
        @unknown default:
            break
        }
    }

    func setMethod(_ method: AppUnlockMethod) {
        preferredMethod = method
        AppLockStore.preferredMethod = method
        isUnlocked = false
    }

    /// Disabling lock itself requires Face ID / passcode confirmation.
    func setLockEnabled(_ enabled: Bool) async {
        isBusy = true
        errorMessage = ""
        defer { isBusy = false }
        do {
            try await LocalAuthService.unlock(reason: enabled ? "Enable NetScanner app lock" : "Disable NetScanner app lock")
            AppLockStore.isLockEnabled = enabled
            lockEnabled = enabled
            isUnlocked = !enabled
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func unlock() async {
        guard lockEnabled else {
            isUnlocked = true
            return
        }
        isBusy = true
        errorMessage = ""
        defer { isBusy = false }
        do {
            switch preferredMethod {
            case .faceID:
                try await LocalAuthService.unlock(reason: "Unlock NetScanner to view your home network")
            case .apple:
                let firstBind = !AppLockStore.hasBoundApple
                try await AppleSignInService.authenticate(bindingIfNeeded: firstBind)
            case .google:
                let firstBind = !AppLockStore.hasBoundGoogle
                try await GoogleSignInService.authenticate(bindingIfNeeded: firstBind)
            }
            isUnlocked = true
        } catch {
            if case LocalAuthError.cancelled = error { return }
            if case AppleSignInError.cancelled = error { return }
            if case GoogleSignInError.cancelled = error { return }
            errorMessage = error.localizedDescription
            isUnlocked = false
        }
    }

    func lockNow() {
        guard lockEnabled else { return }
        isUnlocked = false
        errorMessage = ""
    }
}
