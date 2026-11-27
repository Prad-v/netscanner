import SwiftUI

struct DashboardView: View {
    @EnvironmentObject private var state: AppState
    @State private var consentSubnet = ""

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    header
                    ConnectivityBanner()

                    if let o = state.overview, !o.scanningEnabled {
                        consentCard
                    }

                    if !state.errorMessage.isEmpty {
                        Text(state.errorMessage)
                            .font(.footnote)
                            .foregroundStyle(Theme.danger)
                            .padding(.horizontal, 12)
                    }

                    statsRow
                    actionsRow
                    wifiSection
                    idsSection
                    findingsSection
                    exposuresSection
                    eventsSection
                }
                .padding(.bottom, 24)
            }
            .background(Theme.bg.ignoresSafeArea())
            .refreshable { await state.refresh() }
            .navigationTitle("NetScanner")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button("Account") { state.disconnect() }
                        .foregroundStyle(Theme.accent)
                }
            }
            .onAppear {
                if let subnet = state.overview?.subnet { consentSubnet = subnet }
            }
        }
    }

    private var header: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(liveLabel)
                .font(.caption.weight(.bold))
                .foregroundStyle(Theme.accent)
            Text(networkMeta)
                .font(.caption)
                .foregroundStyle(Theme.muted)
                .padding(.horizontal, 12)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.top, 8)
        .padding(.horizontal, 12)
    }

    private var liveLabel: String {
        guard let o = state.overview else { return "Standby" }
        if !o.scanningEnabled { return "Consent needed" }
        if o.scanMode == "demo" { return "Demo mode" }
        return "Live"
    }

    private var networkMeta: String {
        guard let o = state.overview else { return "Pull to refresh inventory" }
        var parts: [String] = [o.scanMode == "demo" ? "DEMO" : "LIVE"]
        if let ip = o.localIp { parts.append("IP \(ip)") }
        if let subnet = o.subnet, !subnet.isEmpty { parts.append(subnet) }
        if let ssid = o.wifiSsid { parts.append("SSID \(ssid)") }
        if let last = o.lastScanAt { parts.append("last \(last)") }
        if state.offlineCache { parts.append("offline cache") }
        return parts.joined(separator: " · ")
    }

    private var consentCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Consent required")
                .font(.subheadline.weight(.bold))
                .foregroundStyle(Theme.text)
            Text("Confirm you own or administer this Wi‑Fi before scanning.")
                .font(.caption)
                .foregroundStyle(Theme.muted)
            TextField("CIDRs e.g. 192.168.1.0/24, 192.168.86.0/24", text: $consentSubnet)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .padding(10)
                .background(Theme.bg)
                .overlay(RoundedRectangle(cornerRadius: 8).stroke(Theme.border))
                .foregroundStyle(Theme.text)
            Button("I own this network") {
                Task { await state.confirmConsent(subnet: consentSubnet) }
            }
            .buttonStyle(PrimaryButtonStyle())
        }
        .padding(12)
        .background(Theme.surface)
        .overlay(RoundedRectangle(cornerRadius: 12).stroke(Theme.warn.opacity(0.5)))
        .clipShape(RoundedRectangle(cornerRadius: 12))
        .padding(.horizontal, 12)
    }

    private var statsRow: some View {
        let o = state.overview
        return ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 8) {
                statChip("Devices", "\(o?.deviceCount ?? 0)") { state.deviceFilter = .all }
                statChip("Online", "\(o?.onlineCount ?? 0)", color: Theme.accent) { state.deviceFilter = .online }
                statChip("Unknown", "\(o?.unknownCount ?? 0)", color: Theme.warn) { state.deviceFilter = .unknown }
                statChip("Findings", "\(o?.openFindings ?? 0)", color: Theme.danger) {}
                statChip("High-risk", "\(o?.highRiskExposures ?? 0)", color: Theme.warn) {}
                statChip("Anomaly", "\(o?.highAnomalyCount ?? 0)", color: Theme.warn) {
                    state.deviceFilter = .anomaly
                }
                statChip("IDS", "\(o?.idsOpenFindings ?? 0)", color: Theme.danger) {}
            }
            .padding(.horizontal, 12)
        }
    }

    private func statChip(_ label: String, _ value: String, color: Color = Theme.text, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            VStack(spacing: 4) {
                Text(value)
                    .font(.title3.weight(.bold))
                    .foregroundStyle(color)
                Text(label)
                    .font(.caption2)
                    .foregroundStyle(Theme.muted)
            }
            .frame(width: 78)
            .padding(.vertical, 12)
            .background(Theme.surface)
            .overlay(RoundedRectangle(cornerRadius: 12).stroke(Theme.border))
            .clipShape(RoundedRectangle(cornerRadius: 12))
        }
        .buttonStyle(.plain)
    }

    private var actionsRow: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Scans")
                .font(.subheadline.weight(.bold))
                .foregroundStyle(Theme.text)
                .padding(.horizontal, 12)
            HStack(spacing: 8) {
                Button("Discover") { Task { await state.runDiscovery() } }
                    .buttonStyle(PrimaryButtonStyle())
                    .disabled(state.actionBusy)
                Button("Enrich") { Task { await state.runEnrich() } }
                    .buttonStyle(PrimaryButtonStyle(filled: false))
                    .disabled(state.actionBusy)
                Button("Exposure") { Task { await state.runExposure() } }
                    .buttonStyle(PrimaryButtonStyle(filled: false))
                    .disabled(state.actionBusy)
            }
            .padding(.horizontal, 12)
            HStack(spacing: 8) {
                Button("IDS check") { Task { await state.runIdsCheck() } }
                    .buttonStyle(PrimaryButtonStyle(filled: false))
                    .disabled(state.actionBusy)
                Button("Baselines") { Task { await state.captureBaselines() } }
                    .buttonStyle(PrimaryButtonStyle(filled: false))
                    .disabled(state.actionBusy)
                if state.actionBusy || state.isLoading {
                    ProgressView().tint(Theme.accent)
                }
            }
            .padding(.horizontal, 12)
            if !state.statusMessage.isEmpty {
                Text(state.statusMessage)
                    .font(.caption2)
                    .foregroundStyle(Theme.muted)
                    .padding(.horizontal, 12)
            }
        }
    }

    private var wifiSection: some View {
        sectionCard("Wi‑Fi & wireless") {
            if let wifi = state.wifi {
                if let ssid = wifi.ssid {
                    let meta = [wifi.security, wifi.band.map { "\($0) GHz" }, wifi.channel.map { "ch \($0)" }]
                        .compactMap { $0 }
                        .joined(separator: " · ")
                    Text(meta.isEmpty ? "SSID \(ssid)" : "SSID \(ssid) · \(meta)")
                        .font(.caption)
                        .foregroundStyle(Theme.muted)
                }
                if let o = state.overview, let unk = o.unknownWirelessCount, unk > 0 {
                    Text("\(unk) unknown wireless client(s)")
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(Theme.warn)
                }
                ForEach(wifi.checks) { check in
                    VStack(alignment: .leading, spacing: 2) {
                        HStack {
                            Text(check.title).font(.caption.weight(.semibold)).foregroundStyle(Theme.text)
                            Spacer()
                            Text(check.status.uppercased())
                                .font(.caption2.weight(.bold))
                                .foregroundStyle(check.status == "ok" ? Theme.accent : Theme.warn)
                        }
                        Text(check.detail).font(.caption2).foregroundStyle(Theme.muted)
                    }
                    .padding(.vertical, 4)
                }
            } else {
                Text("No checklist yet").font(.caption).foregroundStyle(Theme.muted)
            }
        }
    }

    private var idsSection: some View {
        sectionCard("IDS signals") {
            if let meta = state.idsStatus {
                Text("\(meta.signals.count) signal(s) · \(meta.highAnomalyDevices) high-anomaly · ARP neighbors \(meta.arpNeighbors)")
                    .font(.caption2)
                    .foregroundStyle(Theme.muted)
            } else {
                Text("Run IDS check to refresh ARP / DHCP / DNS signals.")
                    .font(.caption)
                    .foregroundStyle(Theme.muted)
            }
            if state.idsSignals.isEmpty {
                Text("No active signals").font(.caption).foregroundStyle(Theme.muted)
            } else {
                ForEach(state.idsSignals.prefix(8)) { s in
                    VStack(alignment: .leading, spacing: 2) {
                        Text("[\(s.severity)] \(s.kind)")
                            .font(.caption.weight(.bold))
                            .foregroundStyle(Theme.text)
                        Text(s.title).font(.caption2).foregroundStyle(Theme.muted)
                        Text(s.detail).font(.caption2).foregroundStyle(Theme.muted)
                    }
                    .padding(.vertical, 4)
                }
            }
        }
    }

    private var findingsSection: some View {
        sectionCard("Findings") {
            if state.findings.isEmpty {
                Text("No open findings").font(.caption).foregroundStyle(Theme.muted)
            } else {
                ForEach(state.findings.prefix(8)) { f in
                    VStack(alignment: .leading, spacing: 4) {
                        Text("[\(f.severity)] \(f.title)")
                            .font(.caption.weight(.bold))
                            .foregroundStyle(Theme.text)
                        Text(f.detail).font(.caption2).foregroundStyle(Theme.muted)
                        Button("Ack") { Task { await state.ack(f) } }
                            .buttonStyle(PrimaryButtonStyle(filled: false))
                    }
                    .padding(.vertical, 4)
                }
            }
        }
    }

    private var exposuresSection: some View {
        sectionCard("Open exposures") {
            if state.exposures.isEmpty {
                Text("No open exposures").font(.caption).foregroundStyle(Theme.muted)
            } else {
                ForEach(state.exposures.prefix(12)) { e in
                    VStack(alignment: .leading, spacing: 2) {
                        Text("port \(e.port)/\(e.protocolName) · \(e.serviceName ?? "unknown")")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(Theme.text)
                        Text("\(e.severity) · device #\(e.deviceId)")
                            .font(.caption2)
                            .foregroundStyle(Theme.muted)
                        if let hint = e.hardeningHint {
                            Text(hint).font(.caption2).foregroundStyle(Theme.accent)
                        }
                    }
                    .padding(.vertical, 4)
                }
            }
        }
    }

    private var eventsSection: some View {
        sectionCard("Recent events") {
            if state.events.isEmpty {
                Text("No events").font(.caption).foregroundStyle(Theme.muted)
            } else {
                ForEach(state.events.prefix(12)) { e in
                    VStack(alignment: .leading, spacing: 2) {
                        Text(e.eventType).font(.caption.weight(.bold)).foregroundStyle(Theme.text)
                        Text(e.message).font(.caption2).foregroundStyle(Theme.muted)
                        Text(e.createdAt).font(.caption2).foregroundStyle(Theme.muted.opacity(0.8))
                    }
                    .padding(.vertical, 4)
                }
            }
        }
    }

    private func sectionCard<Content: View>(_ title: String, @ViewBuilder content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(title)
                .font(.subheadline.weight(.bold))
                .foregroundStyle(Theme.text)
            content()
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(12)
        .background(Theme.surface)
        .overlay(RoundedRectangle(cornerRadius: 12).stroke(Theme.border))
        .clipShape(RoundedRectangle(cornerRadius: 12))
        .padding(.horizontal, 12)
    }
}
