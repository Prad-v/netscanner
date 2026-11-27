import SwiftUI

struct LoginView: View {
    @EnvironmentObject private var state: AppState
    @FocusState private var focused: Field?

    enum Field { case url, token }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                Spacer(minLength: 36)
                Text("NetScanner")
                    .font(.system(size: 34, weight: .bold, design: .rounded))
                    .foregroundStyle(Theme.text)
                Text("Connect to your home agent. This companion mirrors the dashboard — inventory, scans, settings, and firewall approvals. It does not scan the LAN itself.")
                    .font(.subheadline)
                    .foregroundStyle(Theme.muted)
                    .fixedSize(horizontal: false, vertical: true)

                fieldLabel("Agent URL")
                TextField("http://192.168.x.x:18080", text: $state.agentURL)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .keyboardType(.URL)
                    .focused($focused, equals: .url)
                    .padding(12)
                    .background(Theme.surface)
                    .overlay(RoundedRectangle(cornerRadius: 10).stroke(Theme.border))
                    .clipShape(RoundedRectangle(cornerRadius: 10))
                    .foregroundStyle(Theme.text)

                fieldLabel("API token")
                SecureField("NETSCANNER_API_TOKEN", text: $state.apiToken)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .focused($focused, equals: .token)
                    .padding(12)
                    .background(Theme.surface)
                    .overlay(RoundedRectangle(cornerRadius: 10).stroke(Theme.border))
                    .clipShape(RoundedRectangle(cornerRadius: 10))
                    .foregroundStyle(Theme.text)

                if let c = state.connectivity {
                    HStack(spacing: 8) {
                        Circle()
                            .fill(c.isHealthy ? Theme.accent : (c.agentReachable ? Theme.warn : Theme.danger))
                            .frame(width: 8, height: 8)
                        Text(c.detail)
                            .font(.caption)
                            .foregroundStyle(Theme.muted)
                    }
                    .padding(.top, 4)
                }

                HStack(spacing: 10) {
                    Button {
                        focused = nil
                        Task { await state.testBackendConnection() }
                    } label: {
                        HStack {
                            if state.isTestingConnection { ProgressView().tint(Theme.text) }
                            Text("Test connection")
                        }
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 14)
                        .background(Theme.border)
                        .foregroundStyle(Theme.text)
                        .clipShape(RoundedRectangle(cornerRadius: 10))
                    }
                    .disabled(state.agentURL.trimmingCharacters(in: .whitespaces).isEmpty
                        || state.apiToken.trimmingCharacters(in: .whitespaces).isEmpty
                        || state.isTestingConnection)

                    Button {
                        focused = nil
                        state.saveCredentials()
                    } label: {
                        Text("Open companion")
                            .font(.headline)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 14)
                            .background(Theme.accent.opacity(0.9))
                            .foregroundStyle(Color(red: 0.024, green: 0.129, blue: 0.086))
                            .clipShape(RoundedRectangle(cornerRadius: 10))
                    }
                    .disabled(state.agentURL.trimmingCharacters(in: .whitespaces).isEmpty
                        || state.apiToken.trimmingCharacters(in: .whitespaces).isEmpty)
                }
                .padding(.top, 4)

                Text("Tip: `make device` bakes URL + token in. Test connection checks `/health` then authenticated `/api/v1/health-auth`.")
                    .font(.caption)
                    .foregroundStyle(Theme.muted)
                    .padding(.top, 8)

                if KeychainStore.get(.agentURL) != nil {
                    Button("Clear saved credentials", role: .destructive) {
                        state.clearCredentials()
                    }
                    .font(.caption.weight(.semibold))
                    .padding(.top, 8)
                }

                Spacer(minLength: 40)
            }
            .padding(24)
        }
        .background(Theme.bg.ignoresSafeArea())
    }

    private func fieldLabel(_ text: String) -> some View {
        Text(text.uppercased())
            .font(.caption.weight(.semibold))
            .foregroundStyle(Theme.muted)
            .tracking(0.6)
    }
}
