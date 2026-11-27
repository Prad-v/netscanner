import AuthenticationServices
import Foundation
import UIKit

enum GoogleSignInError: LocalizedError {
    case notConfigured
    case failed(String)
    case mismatchedAccount
    case cancelled

    var errorDescription: String? {
        switch self {
        case .notConfigured:
            return "Google Sign-In is not configured. Set NETSCANNER_GOOGLE_IOS_CLIENT_ID and rebuild with make device."
        case .failed(let msg): return msg
        case .mismatchedAccount: return "This Google account does not match the one bound to NetScanner."
        case .cancelled: return "Sign in cancelled"
        }
    }
}

@MainActor
final class GoogleAuthSession: NSObject, ASWebAuthenticationPresentationContextProviding {
    func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
        UIApplication.shared.connectedScenes
            .compactMap { $0 as? UIWindowScene }
            .flatMap(\.windows)
            .first { $0.isKeyWindow } ?? ASPresentationAnchor()
    }
}

enum GoogleSignInService {
    static var clientID: String? {
        if let fromInfo = Bundle.main.object(forInfoDictionaryKey: "GIDClientID") as? String {
            let trimmed = fromInfo.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty, !trimmed.hasPrefix("$(") { return trimmed }
        }
        let generated = GeneratedGoogleConfig.clientID.trimmingCharacters(in: .whitespacesAndNewlines)
        return generated.isEmpty ? nil : generated
    }

    static var isConfigured: Bool { clientID != nil }

    static var redirectScheme: String? {
        guard let clientID else { return nil }
        return reversedClientIDScheme(clientID)
    }

    @MainActor
    static func authenticate(bindingIfNeeded: Bool) async throws {
        guard let clientID else { throw GoogleSignInError.notConfigured }
        let redirectScheme = reversedClientIDScheme(clientID)
        let redirectURI = "\(redirectScheme):/oauth2redirect/google"

        var comps = URLComponents(string: "https://accounts.google.com/o/oauth2/v2/auth")!
        comps.queryItems = [
            URLQueryItem(name: "client_id", value: clientID),
            URLQueryItem(name: "redirect_uri", value: redirectURI),
            // Implicit id_token for installed apps (local unlock only — not sent to NetScanner agent).
            URLQueryItem(name: "response_type", value: "id_token"),
            URLQueryItem(name: "scope", value: "openid email profile"),
            URLQueryItem(name: "nonce", value: UUID().uuidString.replacingOccurrences(of: "-", with: "")),
            URLQueryItem(name: "prompt", value: "select_account"),
        ]
        guard let authURL = comps.url else {
            throw GoogleSignInError.failed("Could not build Google auth URL")
        }

        let callback = try await startWebAuth(url: authURL, callbackScheme: redirectScheme)
        let items = callbackQueryItems(callback)
        guard let idToken = items["id_token"], let payload = decodeJWTPayload(idToken) else {
            throw GoogleSignInError.failed("Google did not return an ID token — check OAuth client type (iOS) and redirect URI.")
        }
        guard let sub = payload["sub"] as? String, !sub.isEmpty else {
            throw GoogleSignInError.failed("Google ID token missing subject")
        }
        let email = payload["email"] as? String

        if let bound = AppLockStore.googleUserID, !bound.isEmpty, bound != sub {
            throw GoogleSignInError.mismatchedAccount
        }
        if bindingIfNeeded || AppLockStore.googleUserID == nil {
            AppLockStore.googleUserID = sub
            AppLockStore.googleEmail = email
        }
    }

    private static func reversedClientIDScheme(_ clientID: String) -> String {
        let trimmed = clientID.replacingOccurrences(of: ".apps.googleusercontent.com", with: "")
        return "com.googleusercontent.apps.\(trimmed)"
    }

    private static func callbackQueryItems(_ url: URL) -> [String: String] {
        var out: [String: String] = [:]
        let comps = URLComponents(url: url, resolvingAgainstBaseURL: false)
        for item in comps?.queryItems ?? [] {
            if let value = item.value { out[item.name] = value }
        }
        if let fragment = comps?.fragment ?? url.fragment {
            for pair in fragment.split(separator: "&") {
                let kv = pair.split(separator: "=", maxSplits: 1).map(String.init)
                if kv.count == 2 {
                    out[kv[0]] = kv[1].removingPercentEncoding ?? kv[1]
                }
            }
        }
        return out
    }

    @MainActor
    private static func startWebAuth(url: URL, callbackScheme: String) async throws -> URL {
        let anchor = GoogleAuthSession()
        return try await withCheckedThrowingContinuation { cont in
            let session = ASWebAuthenticationSession(url: url, callbackURLScheme: callbackScheme) { callback, error in
                if let error {
                    let ns = error as NSError
                    if ns.domain == ASWebAuthenticationSessionErrorDomain,
                       ns.code == ASWebAuthenticationSessionError.canceledLogin.rawValue {
                        cont.resume(throwing: GoogleSignInError.cancelled)
                    } else {
                        cont.resume(throwing: GoogleSignInError.failed(error.localizedDescription))
                    }
                    return
                }
                guard let callback else {
                    cont.resume(throwing: GoogleSignInError.failed("Empty Google callback"))
                    return
                }
                cont.resume(returning: callback)
            }
            session.presentationContextProvider = anchor
            session.prefersEphemeralWebBrowserSession = true
            // Retain anchor + session until callback
            objc_setAssociatedObject(session, Unmanaged.passUnretained(anchor).toOpaque(), anchor, .OBJC_ASSOCIATION_RETAIN)
            guard session.start() else {
                cont.resume(throwing: GoogleSignInError.failed("Could not start Google sign-in"))
            }
        }
    }

    private static func decodeJWTPayload(_ jwt: String) -> [String: Any]? {
        let parts = jwt.split(separator: ".")
        guard parts.count >= 2 else { return nil }
        var base64 = String(parts[1])
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        while base64.count % 4 != 0 { base64.append("=") }
        guard let data = Data(base64Encoded: base64),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
        else { return nil }
        return obj
    }
}

import ObjectiveC
