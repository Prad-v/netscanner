import SwiftUI

enum Theme {
    static let bg = Color(red: 0.043, green: 0.071, blue: 0.063)
    static let surface = Color(red: 0.090, green: 0.141, blue: 0.122)
    static let card = Color(red: 0.090, green: 0.141, blue: 0.122)
    static let border = Color(red: 0.165, green: 0.239, blue: 0.204)
    static let text = Color(red: 0.906, green: 0.949, blue: 0.925)
    static let muted = Color(red: 0.541, green: 0.639, blue: 0.592)
    static let accent = Color(red: 0.243, green: 0.812, blue: 0.557)
    static let danger = Color(red: 0.910, green: 0.416, blue: 0.361)
    static let warn = Color(red: 0.95, green: 0.72, blue: 0.28)
    static let tabOn = Color(red: 0.106, green: 0.227, blue: 0.176)
}

struct ConnectivityBanner: View {
    @EnvironmentObject private var state: AppState

    var body: some View {
        HStack(spacing: 10) {
            Circle()
                .fill(dotColor)
                .frame(width: 10, height: 10)
                .shadow(color: dotColor.opacity(0.6), radius: state.connectivity?.isHealthy == true ? 4 : 0)
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .font(.caption.weight(.bold))
                    .foregroundStyle(Theme.text)
                Text(subtitle)
                    .font(.caption2)
                    .foregroundStyle(Theme.muted)
                    .lineLimit(2)
            }
            Spacer()
            Button {
                Task { await state.testBackendConnection() }
            } label: {
                if state.isTestingConnection {
                    ProgressView().tint(Theme.accent).scaleEffect(0.8)
                } else {
                    Text("Test")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(Theme.accent)
                }
            }
            .disabled(state.isTestingConnection)
        }
        .padding(12)
        .background(Theme.surface)
        .overlay(RoundedRectangle(cornerRadius: 12).stroke(borderColor, lineWidth: 1))
        .clipShape(RoundedRectangle(cornerRadius: 12))
        .padding(.horizontal, 12)
        .padding(.top, 8)
    }

    private var title: String {
        guard let c = state.connectivity else {
            return state.offlineCache ? "Offline cache" : "Not checked"
        }
        if c.isHealthy { return "Backend connected" }
        if c.agentReachable { return "Agent up · auth failed" }
        return "Backend unreachable"
    }

    private var subtitle: String {
        state.connectivity?.detail
            ?? (state.offlineCache ? "Showing last synced snapshot" : "Tap Test to verify agent + credentials")
    }

    private var dotColor: Color {
        guard let c = state.connectivity else { return Theme.muted }
        if c.isHealthy { return Theme.accent }
        if c.agentReachable { return Theme.warn }
        return Theme.danger
    }

    private var borderColor: Color {
        guard let c = state.connectivity else { return Theme.border }
        if c.isHealthy { return Theme.accent.opacity(0.5) }
        if c.agentReachable { return Theme.warn.opacity(0.5) }
        return Theme.danger.opacity(0.5)
    }
}

struct PrimaryButtonStyle: ButtonStyle {
    var filled: Bool = true
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.caption.weight(.semibold))
            .padding(.horizontal, 12)
            .padding(.vertical, 8)
            .background(filled ? Theme.accent.opacity(configuration.isPressed ? 0.7 : 0.9) : Theme.border)
            .foregroundStyle(filled ? Color(red: 0.024, green: 0.129, blue: 0.086) : Theme.text)
            .clipShape(RoundedRectangle(cornerRadius: 8))
    }
}

struct DangerButtonStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.caption.weight(.semibold))
            .padding(.horizontal, 12)
            .padding(.vertical, 8)
            .background(Color(red: 0.561, green: 0.204, blue: 0.173).opacity(configuration.isPressed ? 0.7 : 1))
            .foregroundStyle(Theme.text)
            .clipShape(RoundedRectangle(cornerRadius: 8))
    }
}
