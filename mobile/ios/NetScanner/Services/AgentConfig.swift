import Foundation

/// Build-time defaults from `Generated/GeneratedAgentConfig.swift` (written by `make device`).
enum AgentConfig {
    static var defaultURL: String {
        let generated = GeneratedAgentConfig.agentURL.trimmingCharacters(in: .whitespacesAndNewlines)
        if !generated.isEmpty { return generated }
        return ProcessInfo.processInfo.environment["NETSCANNER_URL"] ?? ""
    }

    static var defaultToken: String {
        let generated = GeneratedAgentConfig.apiToken.trimmingCharacters(in: .whitespacesAndNewlines)
        if !generated.isEmpty { return generated }
        return ProcessInfo.processInfo.environment["NETSCANNER_API_TOKEN"] ?? ""
    }
}
