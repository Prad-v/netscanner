import Foundation

enum AppUnlockMethod: String, CaseIterable, Identifiable {
    case faceID = "face_id"
    case apple = "apple"
    case google = "google"

    var id: String { rawValue }

    var title: String {
        switch self {
        case .faceID: return "Face ID / Passcode"
        case .apple: return "Sign in with Apple"
        case .google: return "Google"
        }
    }

    var systemImage: String {
        switch self {
        case .faceID: return "faceid"
        case .apple: return "apple.logo"
        case .google: return "g.circle"
        }
    }
}

/// Persisted app-lock preferences (Keychain for identity IDs, UserDefaults for flags).
enum AppLockStore {
    private static let defaults = UserDefaults.standard

    private enum Keys {
        static let lockEnabled = "netscanner.app_lock.enabled"
        static let method = "netscanner.app_lock.method"
        static let relockSeconds = "netscanner.app_lock.relock_seconds"
        static let appleUser = "apple_user_id"
        static let googleUser = "google_user_id"
        static let googleEmail = "google_email"
    }

    /// App lock is enforced by default.
    static var isLockEnabled: Bool {
        get {
            if defaults.object(forKey: Keys.lockEnabled) == nil { return true }
            return defaults.bool(forKey: Keys.lockEnabled)
        }
        set { defaults.set(newValue, forKey: Keys.lockEnabled) }
    }

    static var preferredMethod: AppUnlockMethod {
        get {
            let raw = defaults.string(forKey: Keys.method) ?? AppUnlockMethod.faceID.rawValue
            return AppUnlockMethod(rawValue: raw) ?? .faceID
        }
        set { defaults.set(newValue.rawValue, forKey: Keys.method) }
    }

    /// Re-lock after backgrounding this many seconds (default 15).
    static var relockAfterSeconds: TimeInterval {
        get {
            let v = defaults.double(forKey: Keys.relockSeconds)
            return v > 0 ? v : 15
        }
        set { defaults.set(newValue, forKey: Keys.relockSeconds) }
    }

    static var appleUserID: String? {
        get { KeychainStore.get(.custom(Keys.appleUser)) }
        set {
            if let newValue { KeychainStore.set(newValue, for: .custom(Keys.appleUser)) }
            else { KeychainStore.delete(.custom(Keys.appleUser)) }
        }
    }

    static var googleUserID: String? {
        get { KeychainStore.get(.custom(Keys.googleUser)) }
        set {
            if let newValue { KeychainStore.set(newValue, for: .custom(Keys.googleUser)) }
            else { KeychainStore.delete(.custom(Keys.googleUser)) }
        }
    }

    static var googleEmail: String? {
        get { KeychainStore.get(.custom(Keys.googleEmail)) }
        set {
            if let newValue { KeychainStore.set(newValue, for: .custom(Keys.googleEmail)) }
            else { KeychainStore.delete(.custom(Keys.googleEmail)) }
        }
    }

    static var hasBoundApple: Bool { !(appleUserID ?? "").isEmpty }
    static var hasBoundGoogle: Bool { !(googleUserID ?? "").isEmpty }
}
