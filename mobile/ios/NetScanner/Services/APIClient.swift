import Foundation

enum APIError: LocalizedError {
    case invalidURL
    case http(Int, String)
    case decoding(Error)
    case notLoggedIn

    var errorDescription: String? {
        switch self {
        case .invalidURL: return "Invalid agent URL"
        case .http(let code, let body): return "\(code) \(body)"
        case .decoding(let error): return "Decode error: \(error.localizedDescription)"
        case .notLoggedIn: return "Not logged in"
        }
    }
}

struct TokenPair: Decodable {
    var accessToken: String
    var refreshToken: String
    var tokenType: String
    var expiresIn: Int
    var refreshExpiresIn: Int

    enum CodingKeys: String, CodingKey {
        case accessToken = "access_token"
        case refreshToken = "refresh_token"
        case tokenType = "token_type"
        case expiresIn = "expires_in"
        case refreshExpiresIn = "refresh_expires_in"
    }
}

/// Talks to the home scanner-agent. Does not perform on-device LAN scans.
final class APIClient: @unchecked Sendable {
    var baseURL: String
    private var apiToken: String
    private var accessToken: String?
    private var refreshToken: String?
    private var refreshing: Task<Void, Error>?

    init(
        baseURL: String,
        apiToken: String,
        accessToken: String? = nil,
        refreshToken: String? = nil
    ) {
        self.baseURL = baseURL
        self.apiToken = apiToken
        self.accessToken = accessToken
        self.refreshToken = refreshToken
    }

    var sessionTokens: (access: String, refresh: String)? {
        guard let accessToken, let refreshToken else { return nil }
        return (accessToken, refreshToken)
    }

    private var root: String {
        baseURL.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
    }

    // MARK: - Connectivity probe

    /// Verifies the agent is reachable and credentials actually work.
    func testConnectivity() async -> ConnectivityReport {
        let started = Date()
        var version: String?
        var jwtEnabled: Bool?
        var agentOk = false
        var authOk = false
        var detail = ""

        // 1) Unauthenticated /health
        do {
            guard let url = URL(string: "\(root)/health") else {
                return ConnectivityReport(
                    agentReachable: false, agentVersion: nil, authOk: false, jwtEnabled: nil,
                    latencyMs: nil, detail: "Invalid agent URL", checkedAt: Date()
                )
            }
            var req = URLRequest(url: url)
            req.timeoutInterval = 8
            let (data, response) = try await URLSession.shared.data(for: req)
            let ms = Int(Date().timeIntervalSince(started) * 1000)
            guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
                return ConnectivityReport(
                    agentReachable: false, agentVersion: nil, authOk: false, jwtEnabled: nil,
                    latencyMs: ms, detail: "Agent /health failed", checkedAt: Date()
                )
            }
            if let payload = try? JSONDecoder().decode(HealthPayload.self, from: data) {
                version = payload.version
                agentOk = (payload.status ?? "") == "ok" || http.statusCode == 200
            } else {
                agentOk = true
            }
        } catch {
            return ConnectivityReport(
                agentReachable: false, agentVersion: nil, authOk: false, jwtEnabled: nil,
                latencyMs: Int(Date().timeIntervalSince(started) * 1000),
                detail: "Cannot reach agent: \(error.localizedDescription)",
                checkedAt: Date()
            )
        }

        // 2) Optional JWT health (public)
        if let url = URL(string: "\(root)/api/v1/auth/health") {
            if let (data, response) = try? await URLSession.shared.data(from: url),
               let http = response as? HTTPURLResponse,
               (200..<300).contains(http.statusCode),
               let payload = try? JSONDecoder().decode(AuthHealthPayload.self, from: data) {
                jwtEnabled = payload.jwtEnabled
            }
        }

        // 3) Authenticated check — prefer JWT login then health-auth / overview
        do {
            if accessToken == nil {
                _ = try await loginWithApiToken(clientId: "ios-connectivity")
            }
            let _: [String: String] = try await rawRequest("/health-auth", auth: .bearer)
            authOk = true
            detail = "Agent reachable · auth OK"
        } catch {
            // Fallback: try overview with API token path after fresh login
            do {
                _ = try await loginWithApiToken(clientId: "ios-connectivity")
                _ = try await overview()
                authOk = true
                detail = "Agent reachable · JWT session OK"
            } catch {
                detail = "Agent reachable but auth failed: \(error.localizedDescription)"
            }
        }

        let ms = Int(Date().timeIntervalSince(started) * 1000)
        if authOk && agentOk {
            detail = "Connected · \(ms) ms"
            if let version { detail += " · v\(version)" }
        }
        return ConnectivityReport(
            agentReachable: agentOk,
            agentVersion: version,
            authOk: authOk,
            jwtEnabled: jwtEnabled,
            latencyMs: ms,
            detail: detail,
            checkedAt: Date()
        )
    }

    @discardableResult
    func loginWithApiToken(
        clientId: String = "ios",
        deviceName: String? = nil,
        subject: String = "companion"
    ) async throws -> TokenPair {
        var body: [String: Any] = ["client_id": clientId, "subject": subject]
        if let deviceName, !deviceName.isEmpty { body["device_name"] = deviceName }
        let pair: TokenPair = try await rawRequest("/auth/token", method: "POST", body: body, auth: .apiToken)
        accessToken = pair.accessToken
        refreshToken = pair.refreshToken
        return pair
    }

    private enum AuthStyle { case apiToken, bearer, none }

    private func refreshSession() async throws {
        guard let refreshToken else { throw APIError.notLoggedIn }
        let pair: TokenPair = try await rawRequest(
            "/auth/refresh", method: "POST",
            body: ["refresh_token": refreshToken], auth: .none
        )
        accessToken = pair.accessToken
        self.refreshToken = pair.refreshToken
    }

    private func rawRequest<T: Decodable>(
        _ path: String,
        method: String = "GET",
        body: [String: Any]? = nil,
        auth: AuthStyle,
        retried: Bool = false
    ) async throws -> T {
        guard let url = URL(string: "\(root)/api/v1\(path)") else { throw APIError.invalidURL }
        var req = URLRequest(url: url)
        req.httpMethod = method
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.timeoutInterval = 30
        switch auth {
        case .apiToken:
            req.setValue(apiToken, forHTTPHeaderField: "X-API-Token")
        case .bearer:
            if let accessToken {
                req.setValue("Bearer \(accessToken)", forHTTPHeaderField: "Authorization")
            } else {
                req.setValue(apiToken, forHTTPHeaderField: "X-API-Token")
            }
        case .none:
            break
        }
        if let body {
            req.httpBody = try JSONSerialization.data(withJSONObject: body)
        }
        let (data, response) = try await URLSession.shared.data(for: req)
        guard let http = response as? HTTPURLResponse else {
            throw APIError.http(-1, "No HTTP response")
        }
        if http.statusCode == 401, auth == .bearer, refreshToken != nil, !retried {
            if refreshing == nil {
                refreshing = Task {
                    defer { refreshing = nil }
                    try await refreshSession()
                }
            }
            try await refreshing?.value
            return try await rawRequest(path, method: method, body: body, auth: auth, retried: true)
        }
        guard (200..<300).contains(http.statusCode) else {
            throw APIError.http(http.statusCode, String(data: data, encoding: .utf8) ?? "")
        }
        do {
            return try JSONDecoder().decode(T.self, from: data)
        } catch {
            throw APIError.decoding(error)
        }
    }

    private func request<T: Decodable>(
        _ path: String,
        method: String = "GET",
        body: [String: Any]? = nil
    ) async throws -> T {
        try await rawRequest(path, method: method, body: body, auth: .bearer)
    }

    // MARK: - Inventory

    func overview() async throws -> Overview { try await request("/overview") }
    func devices() async throws -> [Device] { try await request("/devices") }
    func deviceDetail(id: Int) async throws -> DeviceDetail { try await request("/devices/\(id)/detail") }
    func findings() async throws -> [Finding] { try await request("/findings") }
    func events(limit: Int = 50) async throws -> [DeviceEvent] { try await request("/events?limit=\(limit)") }
    func exposures() async throws -> [Exposure] { try await request("/exposures") }
    func wifiChecklist() async throws -> WifiChecklist { try await request("/wifi/checklist") }
    func wifiStatus() async throws -> WifiStatus { try await request("/wifi/status") }
    func wifiAccessPoints(refresh: Bool = false) async throws -> [AccessPoint] {
        try await request("/wifi/access-points?refresh=\(refresh)")
    }
    func deviceSignal(id: Int, hours: Int = 48) async throws -> [WifiSignalPoint] {
        try await request("/devices/\(id)/signal?hours=\(hours)")
    }
    func scans(limit: Int = 50) async throws -> [ScanRun] { try await request("/scans?limit=\(limit)") }
    func settings() async throws -> AppSettings { try await request("/settings") }
    func consent() async throws -> ConsentStatus { try await request("/consent") }

    func saveSettings(_ patch: [String: Any]) async throws -> AppSettingsSave {
        try await request("/settings", method: "PUT", body: patch)
    }

    func confirmConsent(subnet: String? = nil) async throws -> ConsentStatus {
        var body: [String: Any] = ["own_network_confirmed": true]
        if let subnet { body["subnet_scope"] = subnet } else { body["subnet_scope"] = NSNull() }
        return try await request("/consent", method: "POST", body: body)
    }

    func trustDevice(id: Int, trusted: Bool) async throws -> Device {
        try await request("/devices/\(id)", method: "PATCH", body: ["is_trusted": trusted, "is_known": true])
    }

    @discardableResult
    func disposition(id: Int, action: String, confirm: Bool = true) async throws -> DispositionResult {
        try await request("/devices/\(id)/disposition", method: "POST", body: [
            "action": action,
            "confirm": confirm,
            "reason": "iOS companion disposition",
        ])
    }

    func healthReport() async throws -> HealthReportPayload {
        try await request("/reports/health")
    }

    func timeline(days: Int = 7) async throws -> [TimelineItem] {
        try await request("/timeline?days=\(days)")
    }

    func updateDevice(id: Int, fields: [String: Any]) async throws -> Device {
        try await request("/devices/\(id)", method: "PATCH", body: fields)
    }

    func ackFinding(id: Int) async throws -> Finding {
        try await request("/findings/\(id)", method: "PATCH", body: ["status": "acked"])
    }

    @discardableResult
    func firewallAction(action: String, deviceId: Int, target: String, reason: String) async throws -> FirewallActionResult {
        try await request("/firewall/actions", method: "POST", body: [
            "action": action,
            "device_id": deviceId,
            "target": target,
            "reason": reason,
            "confirm": true,
        ])
    }

    func runDiscovery() async throws -> ScanTrigger {
        try await request("/scans/discovery", method: "POST", body: [:])
    }

    func runEnrich() async throws -> ScanTrigger {
        try await request("/scans/enrich", method: "POST", body: [:])
    }

    func runExposure() async throws -> ScanTrigger {
        try await request("/scans/exposure", method: "POST", body: [:])
    }

    func idsStatus() async throws -> IdsStatus {
        try await request("/ids/status")
    }

    @discardableResult
    func captureBaselines() async throws -> IdsBaselineResult {
        try await request("/ids/baseline", method: "POST", body: [:])
    }

    func ping(deviceId: Int) async throws -> ToolResult {
        try await request("/devices/\(deviceId)/tools/ping", method: "POST", body: [:])
    }

    func traceroute(deviceId: Int) async throws -> ToolResult {
        try await request("/devices/\(deviceId)/tools/traceroute", method: "POST", body: [:])
    }

    func wakeOnLan(deviceId: Int) async throws -> ToolResult {
        try await request("/devices/\(deviceId)/tools/wol", method: "POST", body: [:])
    }
}
