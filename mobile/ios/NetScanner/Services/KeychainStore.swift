import Foundation
import Security

enum KeychainStore {
    private static let service = "com.kekaflow.netscanner"

    enum Key: Equatable {
        case agentURL
        case apiToken
        case accessToken
        case refreshToken
        case custom(String)

        var rawValue: String {
            switch self {
            case .agentURL: return "agent_url"
            case .apiToken: return "api_token"
            case .accessToken: return "access_token"
            case .refreshToken: return "refresh_token"
            case .custom(let value): return value
            }
        }
    }

    static func set(_ value: String, for key: Key) {
        let data = Data(value.utf8)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: key.rawValue,
        ]
        SecItemDelete(query as CFDictionary)
        var add = query
        add[kSecValueData as String] = data
        add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        SecItemAdd(add as CFDictionary, nil)
    }

    static func get(_ key: Key) -> String? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: key.rawValue,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess, let data = item as? Data else { return nil }
        return String(data: data, encoding: .utf8)
    }

    static func delete(_ key: Key) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: key.rawValue,
        ]
        SecItemDelete(query as CFDictionary)
    }

    static func clear() {
        for key in [Key.agentURL, Key.apiToken, Key.accessToken, Key.refreshToken] {
            delete(key)
        }
    }

    static func saveSession(access: String, refresh: String) {
        set(access, for: .accessToken)
        set(refresh, for: .refreshToken)
    }

    static func clearSession() {
        delete(.accessToken)
        delete(.refreshToken)
    }
}
