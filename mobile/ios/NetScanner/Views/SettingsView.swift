import SwiftUI

struct SettingsView: View {
    @EnvironmentObject private var state: AppState
    @EnvironmentObject private var appLock: AppLockController

    @State private var subnet = ""
    @State private var discoverySec = 1800
    @State private var exposureSec = 3600
    @State private var monitorSec = 60
    @State private var exposureTimeout = 1.0
    @State private var exposureConcurrency = 32
    @State private var firewallProvider = "mock"
    @State private var firewallURL = ""
    @State private var firewallKey = ""
    @State private var firewallTLS = true
    @State private var historyDays = 90
    @State private var logLevel = "INFO"
    @State private var ownConfirmed = true
    @State private var forceDemo = false
    @State private var skipSweep = false
    @State private var probeDns = true
    @State private var probeNetbios = true
    @State private var probeHttp = true
    @State private var probeSsdp = true
    @State private var probeMdns = true
    @State private var probeSnmp = true
    @State private var probeSmb = true
    @State private var message = ""

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    ConnectivityBanner()
                        .listRowInsets(EdgeInsets())
                        .listRowBackground(Color.clear)
                }

                Section("App lock") {
                    Toggle("Require unlock to open app", isOn: Binding(
                        get: { appLock.lockEnabled },
                        set: { newValue in Task { await appLock.setLockEnabled(newValue) } }
                    ))
                    Picker("Unlock method", selection: Binding(
                        get: { appLock.preferredMethod },
                        set: { appLock.setMethod($0) }
                    )) {
                        ForEach(AppUnlockMethod.allCases) { method in
                            Text(method == .faceID ? appLock.biometryLabel : method.title).tag(method)
                        }
                    }
                    if appLock.preferredMethod == .apple {
                        Text(AppLockStore.hasBoundApple ? "Apple ID bound on this device" : "Will bind Apple ID on next unlock")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    if appLock.preferredMethod == .google {
                        Text(appLock.googleConfigured
                             ? (AppLockStore.hasBoundGoogle ? "Google bound: \(AppLockStore.googleEmail ?? "account")" : "Will bind Google on next unlock")
                             : "Set NETSCANNER_GOOGLE_IOS_CLIENT_ID to enable Google")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    Button("Lock now") { appLock.lockNow() }
                }

                Section("Connection") {
                    LabeledContent("Agent", value: state.agentURL)
                    Button("Test backend connection") {
                        Task { await state.testBackendConnection() }
                    }
                    Button("Disconnect") { state.disconnect() }
                    Button("Clear credentials", role: .destructive) { state.clearCredentials() }
                }

                Section("Network") {
                    TextField("Subnets (comma-separated)", text: $subnet)
                    Toggle("Own network confirmed", isOn: $ownConfirmed)
                }

                Section("Cadence") {
                    Stepper("Discovery \(discoverySec)s", value: $discoverySec, in: 30...86400, step: 60)
                    HStack {
                        ForEach([(900, "15m"), (1800, "30m"), (3600, "60m"), (7200, "2h")], id: \.0) { sec, label in
                            Button(label) { discoverySec = sec }
                                .buttonStyle(PrimaryButtonStyle(filled: discoverySec == sec))
                        }
                    }
                    Stepper("Exposure \(exposureSec)s", value: $exposureSec, in: 60...604800, step: 60)
                    Stepper("Monitor \(monitorSec)s", value: $monitorSec, in: 30...86400, step: 30)
                    HStack {
                        Text("Exposure timeout")
                        Spacer()
                        TextField("sec", value: $exposureTimeout, format: .number)
                            .keyboardType(.decimalPad)
                            .multilineTextAlignment(.trailing)
                            .frame(width: 80)
                    }
                    Stepper("Concurrency \(exposureConcurrency)", value: $exposureConcurrency, in: 1...256)
                }

                Section("Firewall") {
                    Picker("Provider", selection: $firewallProvider) {
                        Text("mock").tag("mock")
                        Text("opnsense").tag("opnsense")
                        Text("unifi").tag("unifi")
                    }
                    TextField("URL", text: $firewallURL)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    SecureField("API key (blank = keep)", text: $firewallKey)
                    Toggle("Verify TLS", isOn: $firewallTLS)
                    if let hint = state.settings?.firewallApiKeyHint {
                        Text(hint).font(.caption).foregroundStyle(.secondary)
                    }
                }

                Section("Retention & logging") {
                    Stepper("History \(historyDays) days", value: $historyDays, in: 1...3650)
                    Picker("Log level", selection: $logLevel) {
                        ForEach(["DEBUG", "INFO", "WARNING", "ERROR"], id: \.self) { Text($0).tag($0) }
                    }
                }

                Section("Enrichment probes") {
                    Toggle("DNS", isOn: $probeDns)
                    Toggle("NetBIOS", isOn: $probeNetbios)
                    Toggle("HTTP", isOn: $probeHttp)
                    Toggle("SSDP", isOn: $probeSsdp)
                    Toggle("mDNS", isOn: $probeMdns)
                    Toggle("SNMP", isOn: $probeSnmp)
                    Toggle("SMB", isOn: $probeSmb)
                }

                Section("Demo / diagnostics") {
                    Toggle("Force demo hosts", isOn: $forceDemo)
                    Toggle("Skip ping sweep", isOn: $skipSweep)
                }

                Section {
                    Button {
                        Task { await save() }
                    } label: {
                        HStack {
                            Spacer()
                            if state.actionBusy { ProgressView() }
                            Text("Save changes")
                            Spacer()
                        }
                    }
                    .disabled(state.actionBusy)
                    if !message.isEmpty {
                        Text(message).font(.caption).foregroundStyle(.secondary)
                    }
                    if !state.errorMessage.isEmpty {
                        Text(state.errorMessage).font(.caption).foregroundStyle(.red)
                    }
                }
            }
            .scrollContentBackground(.hidden)
            .background(Theme.bg.ignoresSafeArea())
            .navigationTitle("Settings")
            .navigationBarTitleDisplayMode(.inline)
            .onAppear(perform: hydrate)
            .onChange(of: state.settings) { _, _ in hydrate() }
            .refreshable { await state.refresh() }
        }
    }

    private func hydrate() {
        guard let s = state.settings else { return }
        subnet = s.subnet
        discoverySec = s.discoveryIntervalSec
        exposureSec = s.exposureIntervalSec
        monitorSec = s.monitorIntervalSec
        exposureTimeout = s.exposureTimeoutSec
        exposureConcurrency = s.exposureConcurrency
        firewallProvider = s.firewallProvider
        firewallURL = s.firewallUrl
        firewallTLS = s.firewallVerifyTls
        historyDays = s.historyDays
        logLevel = s.logLevel
        ownConfirmed = s.ownNetworkConfirmed
        forceDemo = s.forceDemo
        skipSweep = s.skipSweep
        probeDns = s.probeDns
        probeNetbios = s.probeNetbios
        probeHttp = s.probeHttp
        probeSsdp = s.probeSsdp
        probeMdns = s.probeMdns
        probeSnmp = s.probeSnmp
        probeSmb = s.probeSmb
    }

    private func save() async {
        var patch: [String: Any] = [
            "subnet": subnet,
            "own_network_confirmed": ownConfirmed,
            "discovery_interval_sec": discoverySec,
            "exposure_interval_sec": exposureSec,
            "monitor_interval_sec": monitorSec,
            "exposure_timeout_sec": exposureTimeout,
            "exposure_concurrency": exposureConcurrency,
            "firewall_provider": firewallProvider,
            "firewall_url": firewallURL,
            "firewall_verify_tls": firewallTLS,
            "history_days": historyDays,
            "log_level": logLevel,
            "force_demo": forceDemo,
            "skip_sweep": skipSweep,
            "probe_dns": probeDns,
            "probe_netbios": probeNetbios,
            "probe_http": probeHttp,
            "probe_ssdp": probeSsdp,
            "probe_mdns": probeMdns,
            "probe_snmp": probeSnmp,
            "probe_smb": probeSmb,
        ]
        if !firewallKey.isEmpty {
            patch["firewall_api_key"] = firewallKey
        }
        await state.saveSettingsPatch(patch)
        message = state.statusMessage
        firewallKey = ""
    }
}
