import Foundation
import LocalAuthentication

enum LocalAuthError: LocalizedError {
    case unavailable(String)
    case failed(String)
    case cancelled

    var errorDescription: String? {
        switch self {
        case .unavailable(let msg): return msg
        case .failed(let msg): return msg
        case .cancelled: return "Authentication cancelled"
        }
    }
}

enum LocalAuthService {
    static var biometryLabel: String {
        let context = LAContext()
        _ = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
        switch context.biometryType {
        case .faceID: return "Face ID"
        case .touchID: return "Touch ID"
        case .opticID: return "Optic ID"
        default: return "Device passcode"
        }
    }

    static var canUseBiometrics: Bool {
        let context = LAContext()
        return context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
    }

    /// Face ID / Touch ID with device passcode fallback — required to open the app.
    static func unlock(reason: String = "Unlock NetScanner") async throws {
        let context = LAContext()
        context.localizedCancelTitle = "Cancel"
        var error: NSError?
        // Prefer biometrics+passcode; fall back to passcode-only policy.
        let policy: LAPolicy
        if context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &error) {
            policy = .deviceOwnerAuthentication
        } else {
            throw LocalAuthError.unavailable(error?.localizedDescription ?? "Device authentication unavailable")
        }

        do {
            let ok = try await context.evaluatePolicy(policy, localizedReason: reason)
            if !ok { throw LocalAuthError.failed("Authentication failed") }
        } catch let err as LAError {
            switch err.code {
            case .userCancel, .appCancel, .systemCancel:
                throw LocalAuthError.cancelled
            default:
                throw LocalAuthError.failed(err.localizedDescription)
            }
        }
    }
}
