import AuthenticationServices
import SwiftUI

struct AppLockView: View {
    @ObservedObject var lock: AppLockController

    var body: some View {
        VStack(spacing: 20) {
            Spacer()
            Image(systemName: lock.preferredMethod.systemImage)
                .font(.system(size: 56))
                .foregroundStyle(Theme.accent)
                .symbolRenderingMode(.hierarchical)

            Text("NetScanner Locked")
                .font(.system(.title, design: .rounded).weight(.bold))
                .foregroundStyle(Theme.text)

            Text(subtitle)
                .font(.subheadline)
                .foregroundStyle(Theme.muted)
                .multilineTextAlignment(.center)
                .padding(.horizontal, 28)

            if !lock.errorMessage.isEmpty {
                Text(lock.errorMessage)
                    .font(.caption)
                    .foregroundStyle(Theme.danger)
                    .multilineTextAlignment(.center)
                    .padding(.horizontal, 24)
            }

            Button {
                Task { await lock.unlock() }
            } label: {
                HStack {
                    if lock.isBusy { ProgressView().tint(Theme.bg) }
                    Text(primaryButtonTitle)
                        .font(.headline)
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 14)
                .background(Theme.accent.opacity(0.9))
                .foregroundStyle(Color(red: 0.024, green: 0.129, blue: 0.086))
                .clipShape(RoundedRectangle(cornerRadius: 12))
            }
            .disabled(lock.isBusy)
            .padding(.horizontal, 28)
            .padding(.top, 8)

            if lock.preferredMethod == .apple {
                SignInWithAppleButton(.signIn) {
                    Task { await lock.unlock() }
                } onCompletion: { _ in
                    /* handled in unlock() */
                }
                .signInWithAppleButtonStyle(.white)
                .frame(height: 48)
                .padding(.horizontal, 28)
                .opacity(0.001) // primary button triggers the same flow; keep for VoiceOver discoverability if needed
                .accessibilityHidden(true)
            }

            VStack(alignment: .leading, spacing: 8) {
                Text("Unlock with")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(Theme.muted)
                ForEach(AppUnlockMethod.allCases) { method in
                    Button {
                        lock.setMethod(method)
                    } label: {
                        HStack {
                            Image(systemName: method.systemImage)
                            Text(methodTitle(method))
                            Spacer()
                            if lock.preferredMethod == method {
                                Image(systemName: "checkmark.circle.fill")
                                    .foregroundStyle(Theme.accent)
                            }
                        }
                        .foregroundStyle(Theme.text)
                        .padding(12)
                        .background(Theme.surface)
                        .overlay(
                            RoundedRectangle(cornerRadius: 10)
                                .stroke(lock.preferredMethod == method ? Theme.accent : Theme.border)
                        )
                        .clipShape(RoundedRectangle(cornerRadius: 10))
                    }
                    .buttonStyle(.plain)
                    .disabled(method == .google && !lock.googleConfigured)
                }
            }
            .padding(.horizontal, 28)
            .padding(.top, 12)

            if !lock.googleConfigured {
                Text("Google Sign-In needs an iOS OAuth client ID (NETSCANNER_GOOGLE_IOS_CLIENT_ID). Face ID and Sign in with Apple work without extra config.")
                    .font(.caption2)
                    .foregroundStyle(Theme.muted)
                    .padding(.horizontal, 28)
            }

            Spacer()
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(Theme.bg.ignoresSafeArea())
        .task {
            // Auto-prompt Face ID on appear when that method is selected.
            if lock.preferredMethod == .faceID, !lock.isUnlocked {
                await lock.unlock()
            }
        }
    }

    private var subtitle: String {
        switch lock.preferredMethod {
        case .faceID:
            return "Use \(lock.biometryLabel) or your device passcode to open the companion."
        case .apple:
            return AppLockStore.hasBoundApple
                ? "Sign in with the Apple ID bound to this app."
                : "Sign in with Apple to bind this device, then use it to unlock."
        case .google:
            return AppLockStore.hasBoundGoogle
                ? "Sign in with the bound Google account (\(AppLockStore.googleEmail ?? "account"))."
                : "Sign in with Google to bind this device, then use it to unlock."
        }
    }

    private var primaryButtonTitle: String {
        switch lock.preferredMethod {
        case .faceID: return "Unlock with \(lock.biometryLabel)"
        case .apple: return AppLockStore.hasBoundApple ? "Sign in with Apple" : "Bind & unlock with Apple"
        case .google: return AppLockStore.hasBoundGoogle ? "Sign in with Google" : "Bind & unlock with Google"
        }
    }

    private func methodTitle(_ method: AppUnlockMethod) -> String {
        switch method {
        case .faceID: return "\(lock.biometryLabel) / Passcode"
        case .apple: return "Sign in with Apple"
        case .google: return lock.googleConfigured ? "Google" : "Google (not configured)"
        }
    }
}
