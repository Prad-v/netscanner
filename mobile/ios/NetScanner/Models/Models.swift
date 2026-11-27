import Foundation

struct Overview: Codable, Equatable {
    var deviceCount: Int
    var onlineCount: Int
    var unknownCount: Int
    var openFindings: Int
    var highRiskExposures: Int
    var subnet: String?
    var subnets: [String]?
    var localIp: String?
    var scanMode: String?
    var scanningEnabled: Bool
    var firewallProvider: String
    var lastScanAt: String?
    var lastScanSource: String?
    var lastScanCount: Int?
    var lastScanSubnet: String?
    var wifiSsid: String?
    var wifiSecurity: String?
    var wifiBand: String?
    var wifiChannel: Int?
    var wifiSource: String?
    var wirelessCount: Int?
    var wiredCount: Int?
    var unknownWirelessCount: Int?
    var discoveryIntervalSec: Int?
    var probesEnabled: Int?
    var probesTotal: Int?
    var wanUp: Bool?
    var wanLatencyMs: Double?
    var dnsOk: Bool?
    var highAnomalyCount: Int?
    var idsOpenFindings: Int?

    enum CodingKeys: String, CodingKey {
        case deviceCount = "device_count"
        case onlineCount = "online_count"
        case unknownCount = "unknown_count"
        case openFindings = "open_findings"
        case highRiskExposures = "high_risk_exposures"
        case subnet, subnets
        case localIp = "local_ip"
        case scanMode = "scan_mode"
        case scanningEnabled = "scanning_enabled"
        case firewallProvider = "firewall_provider"
        case lastScanAt = "last_scan_at"
        case lastScanSource = "last_scan_source"
        case lastScanCount = "last_scan_count"
        case lastScanSubnet = "last_scan_subnet"
        case wifiSsid = "wifi_ssid"
        case wifiSecurity = "wifi_security"
        case wifiBand = "wifi_band"
        case wifiChannel = "wifi_channel"
        case wifiSource = "wifi_source"
        case wirelessCount = "wireless_count"
        case wiredCount = "wired_count"
        case unknownWirelessCount = "unknown_wireless_count"
        case discoveryIntervalSec = "discovery_interval_sec"
        case probesEnabled = "probes_enabled"
        case probesTotal = "probes_total"
        case wanUp = "wan_up"
        case wanLatencyMs = "wan_latency_ms"
        case dnsOk = "dns_ok"
        case highAnomalyCount = "high_anomaly_count"
        case idsOpenFindings = "ids_open_findings"
    }
}

struct Device: Codable, Identifiable, Equatable {
    var id: Int
    var mac: String
    var ip: String
    var hostname: String?
    var displayName: String?
    var owner: String?
    var vendor: String?
    var brand: String?
    var model: String?
    var deviceType: String?
    var osGuess: String?
    var protocols: String?
    var isKnown: Bool
    var isTrusted: Bool
    var notes: String?
    var firstSeen: String
    var lastSeen: String
    var online: Bool
    var riskScore: Double
    var anomalyScore: Double?
    var baselinePortsJson: String?
    var baselineCapturedAt: String?
    var linkType: String?
    var wifiSsid: String?
    var wifiAp: String?
    var wifiSignal: Double?
    var wifiChannel: Int?
    var wifiBand: String?

    enum CodingKeys: String, CodingKey {
        case id, mac, ip, hostname, owner, vendor, brand, model, notes, online, protocols
        case displayName = "display_name"
        case deviceType = "device_type"
        case osGuess = "os_guess"
        case isKnown = "is_known"
        case isTrusted = "is_trusted"
        case linkType = "link_type"
        case wifiSsid = "wifi_ssid"
        case wifiAp = "wifi_ap"
        case wifiSignal = "wifi_signal"
        case wifiChannel = "wifi_channel"
        case wifiBand = "wifi_band"
        case firstSeen = "first_seen"
        case lastSeen = "last_seen"
        case riskScore = "risk_score"
        case anomalyScore = "anomaly_score"
        case baselinePortsJson = "baseline_ports_json"
        case baselineCapturedAt = "baseline_captured_at"
    }

    var label: String {
        if let displayName, !displayName.isEmpty { return displayName }
        if let hostname, !hostname.isEmpty { return hostname }
        return ip
    }

    var anomalyValue: Double { anomalyScore ?? 0 }
}

struct PresencePoint: Codable, Identifiable, Equatable {
    var bucketHour: String
    var online: Bool
    var samples: Int
    var id: String { bucketHour }

    enum CodingKeys: String, CodingKey {
        case bucketHour = "bucket_hour"
        case online, samples
    }
}

struct DeviceDetail: Codable, Identifiable, Equatable {
    var id: Int
    var mac: String
    var ip: String
    var hostname: String?
    var displayName: String?
    var owner: String?
    var vendor: String?
    var brand: String?
    var model: String?
    var deviceType: String?
    var osGuess: String?
    var protocols: String?
    var isKnown: Bool
    var isTrusted: Bool
    var notes: String?
    var firstSeen: String
    var lastSeen: String
    var online: Bool
    var riskScore: Double
    var anomalyScore: Double?
    var baselinePortsJson: String?
    var baselineCapturedAt: String?
    var exposures: [Exposure]?
    var recentEvents: [DeviceEvent]?
    var presence: [PresencePoint]?

    enum CodingKeys: String, CodingKey {
        case id, mac, ip, hostname, owner, vendor, brand, model, notes, online, protocols
        case displayName = "display_name"
        case deviceType = "device_type"
        case osGuess = "os_guess"
        case isKnown = "is_known"
        case isTrusted = "is_trusted"
        case firstSeen = "first_seen"
        case lastSeen = "last_seen"
        case riskScore = "risk_score"
        case anomalyScore = "anomaly_score"
        case baselinePortsJson = "baseline_ports_json"
        case baselineCapturedAt = "baseline_captured_at"
        case exposures, presence
        case recentEvents = "recent_events"
    }

    var label: String {
        if let displayName, !displayName.isEmpty { return displayName }
        if let hostname, !hostname.isEmpty { return hostname }
        return ip
    }

    var anomalyValue: Double { anomalyScore ?? 0 }

    var asDevice: Device {
        Device(
            id: id, mac: mac, ip: ip, hostname: hostname, displayName: displayName,
            owner: owner, vendor: vendor, brand: brand, model: model, deviceType: deviceType,
            osGuess: osGuess, protocols: protocols, isKnown: isKnown, isTrusted: isTrusted,
            notes: notes, firstSeen: firstSeen, lastSeen: lastSeen, online: online, riskScore: riskScore,
            anomalyScore: anomalyScore, baselinePortsJson: baselinePortsJson,
            baselineCapturedAt: baselineCapturedAt
        )
    }
}

struct Exposure: Codable, Identifiable, Equatable {
    var id: Int
    var deviceId: Int
    var port: Int
    var protocolName: String
    var serviceName: String?
    var severity: String
    var expected: Bool
    var hardeningHint: String?
    var firstSeen: String
    var lastSeen: String
    var open: Bool

    enum CodingKeys: String, CodingKey {
        case id, port, severity, expected, open
        case deviceId = "device_id"
        case protocolName = "protocol"
        case serviceName = "service_name"
        case hardeningHint = "hardening_hint"
        case firstSeen = "first_seen"
        case lastSeen = "last_seen"
    }
}

struct Finding: Codable, Identifiable, Equatable {
    var id: Int
    var deviceId: Int?
    var title: String
    var detail: String
    var severity: String
    var recommendedAction: String?
    var status: String
    var createdAt: String
    var updatedAt: String

    enum CodingKeys: String, CodingKey {
        case id, title, detail, severity, status
        case deviceId = "device_id"
        case recommendedAction = "recommended_action"
        case createdAt = "created_at"
        case updatedAt = "updated_at"
    }
}

struct DeviceEvent: Codable, Identifiable, Equatable {
    var id: Int
    var deviceId: Int?
    var eventType: String
    var message: String
    var severity: String
    var createdAt: String

    enum CodingKeys: String, CodingKey {
        case id, message, severity
        case deviceId = "device_id"
        case eventType = "event_type"
        case createdAt = "created_at"
    }
}

struct WifiCheck: Codable, Identifiable, Equatable {
    var id: String
    var title: String
    var status: String
    var detail: String
    var action: String
}

struct WifiChecklist: Codable, Equatable {
    var ssid: String?
    var security: String?
    var bssid: String?
    var channel: Int?
    var band: String?
    var source: String?
    var checks: [WifiCheck]
}

struct WifiStatus: Codable, Equatable {
    var ssid: String?
    var bssid: String?
    var security: String?
    var channel: Int?
    var band: String?
    var signalDbm: Double?
    var signalPct: Double?
    var link: String?
    var iface: String?
    var source: String
    var detail: String?

    enum CodingKeys: String, CodingKey {
        case ssid, bssid, security, channel, band, link, iface, source, detail
        case signalDbm = "signal_dbm"
        case signalPct = "signal_pct"
    }
}

struct AccessPoint: Codable, Identifiable, Equatable {
    var id: Int
    var apId: String
    var name: String?
    var mac: String?
    var model: String?
    var ip: String?
    var adopted: Bool?
    var state: String?
    var clients: Int?
    var source: String
    var firstSeen: String?
    var lastSeen: String?

    enum CodingKeys: String, CodingKey {
        case id, name, mac, model, ip, adopted, state, clients, source
        case apId = "ap_id"
        case firstSeen = "first_seen"
        case lastSeen = "last_seen"
    }
}

struct WifiSignalPoint: Codable, Equatable {
    var sampledAt: String
    var signal: Double?
    var ssid: String?
    var ap: String?
    var channel: Int?
    var band: String?

    enum CodingKeys: String, CodingKey {
        case signal, ssid, ap, channel, band
        case sampledAt = "sampled_at"
    }
}

struct ScanRun: Codable, Identifiable, Equatable {
    var id: Int
    var scanType: String
    var source: String
    var subnet: String?
    var status: String
    var deviceCount: Int
    var detailJson: String?
    var errorMessage: String?
    var startedAt: String
    var finishedAt: String?

    enum CodingKeys: String, CodingKey {
        case id, source, subnet, status
        case scanType = "scan_type"
        case deviceCount = "device_count"
        case detailJson = "detail_json"
        case errorMessage = "error_message"
        case startedAt = "started_at"
        case finishedAt = "finished_at"
    }
}

struct ScanTrigger: Codable {
    var started: Bool
    var message: String
}

struct DispositionResult: Codable {
    var action: String
    var message: String
    var firewallStatus: String?
    var device: Device

    enum CodingKeys: String, CodingKey {
        case action, message, device
        case firewallStatus = "firewall_status"
    }
}

struct HealthReportPayload: Codable {
    var generatedAt: String
    var summary: String
    var markdown: String

    enum CodingKeys: String, CodingKey {
        case generatedAt = "generated_at"
        case summary, markdown
    }
}

struct TimelineItem: Codable, Identifiable {
    var id: Int
    var kind: String
    var title: String
    var detail: String
    var severity: String
    var createdAt: String
    var deviceId: Int?

    enum CodingKeys: String, CodingKey {
        case id, kind, title, detail, severity
        case createdAt = "created_at"
        case deviceId = "device_id"
    }
}

struct IdsSignal: Codable, Identifiable, Equatable {
    var kind: String
    var severity: String
    var title: String
    var detail: String
    var deviceId: Int?
    var recommendedAction: String?

    var id: String { "\(kind)-\(title)-\(deviceId.map(String.init) ?? "g")" }

    enum CodingKeys: String, CodingKey {
        case kind, severity, title, detail
        case deviceId = "device_id"
        case recommendedAction = "recommended_action"
    }
}

struct IdsStatus: Codable, Equatable {
    var signals: [IdsSignal]
    var arpNeighbors: Int
    var baselinesCaptured: Int
    var highAnomalyDevices: Int

    enum CodingKeys: String, CodingKey {
        case signals
        case arpNeighbors = "arp_neighbors"
        case baselinesCaptured = "baselines_captured"
        case highAnomalyDevices = "high_anomaly_devices"
    }
}

struct IdsBaselineResult: Codable {
    var captured: Int
    var message: String
}

struct ToolResult: Codable {
    var ok: Bool
    var tool: String
    var target: String
    var output: String
    var summary: String
}

struct ConsentStatus: Codable {
    var ownNetworkConfirmed: Bool
    var confirmedAt: String?
    var subnetScope: String?
    var scanningEnabled: Bool

    enum CodingKeys: String, CodingKey {
        case ownNetworkConfirmed = "own_network_confirmed"
        case confirmedAt = "confirmed_at"
        case subnetScope = "subnet_scope"
        case scanningEnabled = "scanning_enabled"
    }
}

struct AppSettings: Codable, Equatable {
    var host: String
    var port: Int
    var dataDir: String
    var subnet: String
    var subnets: [String]?
    var ownNetworkConfirmed: Bool
    var discoveryIntervalSec: Int
    var exposureIntervalSec: Int
    var monitorIntervalSec: Int
    var exposureTimeoutSec: Double
    var exposureConcurrency: Int
    var firewallProvider: String
    var firewallUrl: String
    var firewallApiKey: String?
    var firewallApiKeySet: Bool?
    var firewallApiKeyHint: String?
    var firewallVerifyTls: Bool
    var historyDays: Int
    var logLevel: String
    var forceDemo: Bool
    var skipSweep: Bool
    var probeDns: Bool
    var probeNetbios: Bool
    var probeHttp: Bool
    var probeSsdp: Bool
    var probeMdns: Bool
    var probeSnmp: Bool
    var probeSmb: Bool
    var updatedAt: String?
    var restartRequiredFields: [String]?

    enum CodingKeys: String, CodingKey {
        case host, port, subnet, subnets
        case dataDir = "data_dir"
        case ownNetworkConfirmed = "own_network_confirmed"
        case discoveryIntervalSec = "discovery_interval_sec"
        case exposureIntervalSec = "exposure_interval_sec"
        case monitorIntervalSec = "monitor_interval_sec"
        case exposureTimeoutSec = "exposure_timeout_sec"
        case exposureConcurrency = "exposure_concurrency"
        case firewallProvider = "firewall_provider"
        case firewallUrl = "firewall_url"
        case firewallApiKey = "firewall_api_key"
        case firewallApiKeySet = "firewall_api_key_set"
        case firewallApiKeyHint = "firewall_api_key_hint"
        case firewallVerifyTls = "firewall_verify_tls"
        case historyDays = "history_days"
        case logLevel = "log_level"
        case forceDemo = "force_demo"
        case skipSweep = "skip_sweep"
        case probeDns = "probe_dns"
        case probeNetbios = "probe_netbios"
        case probeHttp = "probe_http"
        case probeSsdp = "probe_ssdp"
        case probeMdns = "probe_mdns"
        case probeSnmp = "probe_snmp"
        case probeSmb = "probe_smb"
        case updatedAt = "updated_at"
        case restartRequiredFields = "restart_required_fields"
    }
}

struct AppSettingsSave: Codable {
    var settings: AppSettings
    var restartRequired: [String]?
    var message: String

    enum CodingKeys: String, CodingKey {
        case settings, message
        case restartRequired = "restart_required"
    }
}

struct FirewallActionResult: Codable {
    var id: Int?
    var status: String?
    var action: String?
    var target: String?
}

struct ConnectivityReport: Equatable {
    var agentReachable: Bool
    var agentVersion: String?
    var authOk: Bool
    var jwtEnabled: Bool?
    var latencyMs: Int?
    var detail: String
    var checkedAt: Date

    var isHealthy: Bool { agentReachable && authOk }
}

struct CompanionCache: Codable {
    var overview: Overview?
    var devices: [Device]
    var findings: [Finding]
    var events: [DeviceEvent]
    var exposures: [Exposure]
    var wifi: WifiChecklist?
    var scans: [ScanRun]
    var savedAt: String
}

struct HealthPayload: Codable {
    var status: String?
    var service: String?
    var version: String?
}

struct AuthHealthPayload: Codable {
    var jwtEnabled: Bool?
    var status: String?

    enum CodingKeys: String, CodingKey {
        case status
        case jwtEnabled = "jwt_enabled"
    }
}
