import Foundation
import SwiftUI
import UIKit

enum DeviceFilter: String, CaseIterable, Identifiable {
    case all, online, offline, unknown, trusted, anomaly
    var id: String { rawValue }
    var label: String {
        switch self {
        case .all: return "All"
        case .online: return "Online"
        case .offline: return "Offline"
        case .unknown: return "Unknown"
        case .trusted: return "Trusted"
        case .anomaly: return "Anomaly ≥40"
        }
    }
}

@MainActor
final class AppState: ObservableObject {
    @Published var agentURL: String = ""
    @Published var apiToken: String = ""
    @Published var isConfigured: Bool = false
    @Published var overview: Overview?
    @Published var devices: [Device] = []
    @Published var findings: [Finding] = []
    @Published var events: [DeviceEvent] = []
    @Published var exposures: [Exposure] = []
    @Published var wifi: WifiChecklist?
    @Published var scans: [ScanRun] = []
    @Published var settings: AppSettings?
    @Published var isLoading = false
    @Published var actionBusy = false
    @Published var errorMessage: String = ""
    @Published var statusMessage: String = ""
    @Published var offlineCache = false
    @Published var query: String = ""
    @Published var deviceFilter: DeviceFilter = .all
    @Published var typeFilter: String = "all"
    @Published var connectivity: ConnectivityReport?
    @Published var isTestingConnection = false
    @Published var healthReport: HealthReportPayload?
    @Published var timeline: [TimelineItem] = []
    @Published var idsStatus: IdsStatus?
    @Published var idsSignals: [IdsSignal] = []

    private var accessToken: String?
    private var refreshToken: String?

    private let cacheURL: URL = {
        let dir = FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask).first!
        return dir.appendingPathComponent("netscanner.companion.cache.v2.json")
    }()

    init() {
        let url = KeychainStore.get(.agentURL) ?? AgentConfig.defaultURL
        let token = KeychainStore.get(.apiToken) ?? AgentConfig.defaultToken
        agentURL = url
        apiToken = token
        accessToken = KeychainStore.get(.accessToken)
        refreshToken = KeychainStore.get(.refreshToken)
        isConfigured = !url.isEmpty && !token.isEmpty
        if isConfigured, KeychainStore.get(.agentURL) == nil {
            KeychainStore.set(url, for: .agentURL)
            KeychainStore.set(token, for: .apiToken)
        }
        loadCache()
    }

    private func makeClient() -> APIClient? {
        guard !agentURL.isEmpty, !apiToken.isEmpty else { return nil }
        return APIClient(
            baseURL: agentURL,
            apiToken: apiToken,
            accessToken: accessToken,
            refreshToken: refreshToken
        )
    }

    var deviceTypes: [String] {
        Array(Set(devices.map { $0.deviceType ?? "unknown" })).sorted()
    }

    var filteredDevices: [Device] {
        let q = query.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return devices.filter { d in
            switch deviceFilter {
            case .all: break
            case .online: if !d.online { return false }
            case .offline: if d.online { return false }
            case .unknown: if d.isKnown { return false }
            case .trusted: if !d.isTrusted { return false }
            case .anomaly: if d.anomalyValue < 40 { return false }
            }
            if typeFilter != "all", (d.deviceType ?? "unknown") != typeFilter { return false }
            if q.isEmpty { return true }
            return [d.displayName, d.hostname, d.owner, d.ip, d.mac, d.vendor, d.brand, d.model, d.deviceType, d.osGuess]
                .compactMap { $0 }
                .joined(separator: " ")
                .lowercased()
                .contains(q)
        }
    }

    func saveCredentials() {
        let url = agentURL.trimmingCharacters(in: .whitespacesAndNewlines)
        let token = apiToken.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !url.isEmpty, !token.isEmpty else { return }
        KeychainStore.set(url, for: .agentURL)
        KeychainStore.set(token, for: .apiToken)
        agentURL = url
        apiToken = token
        isConfigured = true
        Task { await bootstrapAndRefresh() }
    }

    func disconnect() { isConfigured = false }

    func clearCredentials() {
        KeychainStore.clear()
        agentURL = ""; apiToken = ""
        accessToken = nil; refreshToken = nil
        isConfigured = false
        overview = nil; devices = []; findings = []; events = []
        exposures = []; wifi = nil; scans = []; settings = nil
        connectivity = nil
        try? FileManager.default.removeItem(at: cacheURL)
    }

    /// Explicit backend connectivity test (health + auth).
    func testBackendConnection() async {
        guard let client = makeClient() else {
            connectivity = ConnectivityReport(
                agentReachable: false, agentVersion: nil, authOk: false, jwtEnabled: nil,
                latencyMs: nil, detail: "Enter agent URL and API token first", checkedAt: Date()
            )
            return
        }
        isTestingConnection = true
        defer { isTestingConnection = false }
        let report = await client.testConnectivity()
        connectivity = report
        persistSession(from: client)
        if !report.isHealthy {
            errorMessage = report.detail
        } else {
            errorMessage = ""
            statusMessage = report.detail
        }
    }

    func bootstrapAndRefresh() async {
        guard let client = makeClient() else { return }
        isLoading = true
        errorMessage = ""
        defer { isLoading = false }

        // Always probe connectivity first so the UI shows real backend status.
        let report = await client.testConnectivity()
        connectivity = report
        persistSession(from: client)
        if !report.isHealthy {
            errorMessage = report.detail
            offlineCache = true
            return
        }

        do {
            if accessToken == nil || refreshToken == nil {
                let pair = try await client.loginWithApiToken(clientId: "ios", deviceName: UIDevice.current.name)
                accessToken = pair.accessToken
                refreshToken = pair.refreshToken
                KeychainStore.saveSession(access: pair.accessToken, refresh: pair.refreshToken)
            }
            await loadInventory(using: makeClient() ?? client)
        } catch {
            KeychainStore.clearSession()
            accessToken = nil
            refreshToken = nil
            do {
                let pair = try await client.loginWithApiToken(clientId: "ios", deviceName: UIDevice.current.name)
                accessToken = pair.accessToken
                refreshToken = pair.refreshToken
                KeychainStore.saveSession(access: pair.accessToken, refresh: pair.refreshToken)
                await loadInventory(using: makeClient() ?? client)
            } catch {
                errorMessage = error.localizedDescription
                offlineCache = true
            }
        }
    }

    func refresh() async { await bootstrapAndRefresh() }

    private func loadInventory(using client: APIClient) async {
        do {
            async let o = client.overview()
            async let d = client.devices()
            async let f = client.findings()
            async let e = client.events(limit: 50)
            async let x = client.exposures()
            async let w = client.wifiChecklist()
            async let s = client.scans(limit: 40)
            async let st = client.settings()
            let (ov, devs, finds, evs, exps, wifiList, scanRows, sett) = try await (o, d, f, e, x, w, s, st)
            persistSession(from: client)
            overview = ov
            devices = devs
            findings = finds.filter { $0.status == "open" }
            events = evs
            exposures = exps.filter(\.open)
            wifi = wifiList
            scans = scanRows
            settings = sett
            offlineCache = false
            statusMessage = connectivity?.detail ?? "Synced"
            persistCache()
        } catch {
            errorMessage = error.localizedDescription
            offlineCache = true
        }
    }

    // MARK: - Actions

    func trust(_ device: Device) async {
        await runAction { client in
            if device.isTrusted {
                _ = try await client.trustDevice(id: device.id, trusted: false)
            } else {
                _ = try await client.disposition(id: device.id, action: "trust", confirm: false)
            }
        }
    }

    func disposition(_ device: Device, action: String) async {
        await runAction { client in
            _ = try await client.disposition(
                id: device.id,
                action: action,
                confirm: action != "trust"
            )
        }
    }

    func loadHealth() async {
        guard let client = makeClient() else { return }
        do {
            healthReport = try await client.healthReport()
            overview = try await client.overview()
            persistSession(from: client)
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func loadTimeline() async {
        guard let client = makeClient() else { return }
        do {
            timeline = try await client.timeline(days: 7)
            persistSession(from: client)
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func saveDeviceLabels(id: Int, displayName: String, owner: String) async {
        await runAction { client in
            _ = try await client.updateDevice(id: id, fields: [
                "display_name": displayName,
                "owner": owner,
                "is_known": true,
            ])
        }
    }

    func firewall(action: String, device: Device, target: String) async {
        await runAction { client in
            _ = try await client.firewallAction(
                action: action, deviceId: device.id, target: target,
                reason: "Companion-approved \(action)"
            )
        }
    }

    func ack(_ finding: Finding) async {
        await runAction { client in
            _ = try await client.ackFinding(id: finding.id)
        }
    }

    func runDiscovery() async {
        await runScanAction { try await $0.runDiscovery() }
    }

    func runEnrich() async {
        await runScanAction { try await $0.runEnrich() }
    }

    func runExposure() async {
        await runScanAction { try await $0.runExposure() }
    }

    func runIdsCheck() async {
        guard let client = makeClient() else { return }
        actionBusy = true
        defer { actionBusy = false }
        do {
            let result = try await client.idsStatus()
            persistSession(from: client)
            idsStatus = result
            idsSignals = result.signals
            overview = try await client.overview()
            devices = try await client.devices()
            findings = try await client.findings().filter { $0.status == "open" }
            let n = result.signals.count
            statusMessage = n > 0
                ? "IDS: \(n) signal(s), \(result.highAnomalyDevices) high-anomaly"
                : "IDS clear · \(result.highAnomalyDevices) high-anomaly · baselines +\(result.baselinesCaptured)"
            persistCache()
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func captureBaselines() async {
        await runAction { client in
            let result = try await client.captureBaselines()
            statusMessage = result.message
        }
    }

    func confirmConsent(subnet: String) async {
        await runAction { client in
            _ = try await client.confirmConsent(subnet: subnet.isEmpty ? nil : subnet)
        }
    }

    func saveSettingsPatch(_ patch: [String: Any]) async {
        guard let client = makeClient() else { return }
        actionBusy = true
        defer { actionBusy = false }
        do {
            let result = try await client.saveSettings(patch)
            settings = result.settings
            statusMessage = result.message
            persistSession(from: client)
            await refresh()
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func loadDeviceDetail(id: Int) async -> DeviceDetail? {
        guard let client = makeClient() else { return nil }
        do {
            let detail = try await client.deviceDetail(id: id)
            persistSession(from: client)
            return detail
        } catch {
            errorMessage = error.localizedDescription
            return nil
        }
    }

    func runTool(deviceId: Int, tool: String) async -> ToolResult? {
        guard let client = makeClient() else { return nil }
        actionBusy = true
        defer { actionBusy = false }
        do {
            let result: ToolResult
            switch tool {
            case "ping": result = try await client.ping(deviceId: deviceId)
            case "traceroute": result = try await client.traceroute(deviceId: deviceId)
            case "wol": result = try await client.wakeOnLan(deviceId: deviceId)
            default: return nil
            }
            persistSession(from: client)
            statusMessage = result.summary
            return result
        } catch {
            errorMessage = error.localizedDescription
            return nil
        }
    }

    private func runAction(_ work: (APIClient) async throws -> Void) async {
        guard let client = makeClient() else { return }
        actionBusy = true
        defer { actionBusy = false }
        do {
            try await work(client)
            persistSession(from: client)
            await refresh()
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    private func runScanAction(_ work: (APIClient) async throws -> ScanTrigger) async {
        guard let client = makeClient() else { return }
        actionBusy = true
        defer { actionBusy = false }
        do {
            let trigger = try await work(client)
            statusMessage = trigger.message
            persistSession(from: client)
            try? await Task.sleep(nanoseconds: 800_000_000)
            await refresh()
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    private func persistSession(from client: APIClient) {
        if let session = client.sessionTokens {
            accessToken = session.access
            refreshToken = session.refresh
            KeychainStore.saveSession(access: session.access, refresh: session.refresh)
        }
    }

    private func persistCache() {
        let blob = CompanionCache(
            overview: overview, devices: devices, findings: findings, events: events,
            exposures: exposures, wifi: wifi, scans: scans,
            savedAt: ISO8601DateFormatter().string(from: Date())
        )
        if let data = try? JSONEncoder().encode(blob) {
            try? data.write(to: cacheURL, options: .atomic)
        }
    }

    private func loadCache() {
        guard let data = try? Data(contentsOf: cacheURL),
              let blob = try? JSONDecoder().decode(CompanionCache.self, from: data)
        else { return }
        overview = blob.overview
        devices = blob.devices
        findings = blob.findings
        events = blob.events
        exposures = blob.exposures
        wifi = blob.wifi
        scans = blob.scans
        offlineCache = true
    }
}
