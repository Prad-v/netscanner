import AuthenticationServices
import Foundation
import UIKit

enum AppleSignInError: LocalizedError {
    case failed(String)
    case mismatchedAccount
    case cancelled

    var errorDescription: String? {
        switch self {
        case .failed(let msg): return msg
        case .mismatchedAccount: return "This Apple ID does not match the account bound to NetScanner on this device."
        case .cancelled: return "Sign in cancelled"
        }
    }
}

@MainActor
final class AppleSignInCoordinator: NSObject, ASAuthorizationControllerDelegate, ASAuthorizationControllerPresentationContextProviding {
    private var continuation: CheckedContinuation<ASAuthorization, Error>?

    func signIn() async throws -> ASAuthorization {
        try await withCheckedThrowingContinuation { cont in
            self.continuation = cont
            let provider = ASAuthorizationAppleIDProvider()
            let request = provider.createRequest()
            request.requestedScopes = [.fullName, .email]
            let controller = ASAuthorizationController(authorizationRequests: [request])
            controller.delegate = self
            controller.presentationContextProvider = self
            controller.performRequests()
        }
    }

    func presentationAnchor(for controller: ASAuthorizationController) -> ASPresentationAnchor {
        UIApplication.shared.connectedScenes
            .compactMap { $0 as? UIWindowScene }
            .flatMap(\.windows)
            .first { $0.isKeyWindow } ?? ASPresentationAnchor()
    }

    func authorizationController(controller: ASAuthorizationController, didCompleteWithAuthorization authorization: ASAuthorization) {
        continuation?.resume(returning: authorization)
        continuation = nil
    }

    func authorizationController(controller: ASAuthorizationController, didCompleteWithError error: Error) {
        if let err = error as? ASAuthorizationError, err.code == .canceled {
            continuation?.resume(throwing: AppleSignInError.cancelled)
        } else {
            continuation?.resume(throwing: AppleSignInError.failed(error.localizedDescription))
        }
        continuation = nil
    }
}

enum AppleSignInService {
    @MainActor
    static func authenticate(bindingIfNeeded: Bool) async throws {
        let coordinator = AppleSignInCoordinator()
        let auth = try await coordinator.signIn()
        guard let credential = auth.credential as? ASAuthorizationAppleIDCredential else {
            throw AppleSignInError.failed("Missing Apple ID credential")
        }
        let userID = credential.user
        if let bound = AppLockStore.appleUserID, !bound.isEmpty, bound != userID {
            throw AppleSignInError.mismatchedAccount
        }
        if bindingIfNeeded || AppLockStore.appleUserID == nil {
            AppLockStore.appleUserID = userID
        }
        let state = try await credentialState(for: userID)
        switch state {
        case .authorized:
            return
        case .revoked, .notFound:
            AppLockStore.appleUserID = nil
            throw AppleSignInError.failed("Apple ID authorization revoked — sign in again.")
        default:
            return
        }
    }

    private static func credentialState(for userID: String) async throws -> ASAuthorizationAppleIDProvider.CredentialState {
        try await withCheckedThrowingContinuation { cont in
            ASAuthorizationAppleIDProvider().getCredentialState(forUserID: userID) { state, error in
                if let error {
                    cont.resume(throwing: AppleSignInError.failed(error.localizedDescription))
                } else {
                    cont.resume(returning: state)
                }
            }
        }
    }
}
