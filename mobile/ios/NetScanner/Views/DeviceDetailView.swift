import SwiftUI

struct DeviceDetailView: View {
    @EnvironmentObject private var state: AppState
    let deviceId: Int
    let seed: Device

    @State private var detail: DeviceDetail?
    @State private var displayName = ""
    @State private var owner = ""
    @State private var toolOutput = ""
    @State private var loading = true

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                if loading && detail == nil {
                    ProgressView().tint(Theme.accent).frame(maxWidth: .infinity).padding()
                }

                labelsCard
                dispositionCard
                presenceCard
                infoGrid
                toolsCard
                firewallCard
                if !toolOutput.isEmpty {
                    Text(toolOutput)
                        .font(.system(.caption, design: .monospaced))
                        .foregroundStyle(Theme.muted)
                        .padding(10)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Theme.surface)
                        .clipShape(RoundedRectangle(cornerRadius: 10))
                }
                portsCard
                eventsCard
            }
            .padding(16)
        }
        .background(Theme.bg.ignoresSafeArea())
        .navigationTitle(detail?.label ?? seed.label)
        .navigationBarTitleDisplayMode(.inline)
        .task { await reload() }
        .refreshable { await reload() }
    }

    private var current: DeviceDetail {
        detail ?? DeviceDetail(
            id: seed.id, mac: seed.mac, ip: seed.ip, hostname: seed.hostname,
            displayName: seed.displayName, owner: seed.owner, vendor: seed.vendor,
            brand: seed.brand, model: seed.model, deviceType: seed.deviceType,
            osGuess: seed.osGuess, protocols: seed.protocols, isKnown: seed.isKnown,
            isTrusted: seed.isTrusted, notes: seed.notes, firstSeen: seed.firstSeen,
            lastSeen: seed.lastSeen, online: seed.online, riskScore: seed.riskScore,
            anomalyScore: seed.anomalyScore, baselinePortsJson: seed.baselinePortsJson,
            baselineCapturedAt: seed.baselineCapturedAt,
            exposures: nil, recentEvents: nil, presence: nil
        )
    }

    private var labelsCard: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Labels").font(.subheadline.weight(.bold)).foregroundStyle(Theme.text)
            TextField("Display name", text: $displayName)
                .padding(10).background(Theme.surface)
                .overlay(RoundedRectangle(cornerRadius: 8).stroke(Theme.border))
                .foregroundStyle(Theme.text)
            TextField("Owner", text: $owner)
                .padding(10).background(Theme.surface)
                .overlay(RoundedRectangle(cornerRadius: 8).stroke(Theme.border))
                .foregroundStyle(Theme.text)
            Button("Save") {
                Task {
                    await state.saveDeviceLabels(id: deviceId, displayName: displayName, owner: owner)
                    await reload()
                }
            }
            .buttonStyle(PrimaryButtonStyle())
        }
    }

    private var presenceCard: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Presence (7 days)").font(.subheadline.weight(.bold)).foregroundStyle(Theme.text)
            if let presence = detail?.presence, !presence.isEmpty {
                HStack(spacing: 2) {
                    ForEach(presence.suffix(84)) { p in
                        RoundedRectangle(cornerRadius: 1)
                            .fill(p.online ? Theme.accent : Theme.border)
                            .frame(width: 3, height: 18)
                    }
                }
            } else {
                Text("No presence samples yet — run discover a few times.")
                    .font(.caption)
                    .foregroundStyle(Theme.muted)
            }
        }
    }

    private var infoGrid: some View {
        let d = current
        return VStack(alignment: .leading, spacing: 8) {
            Text("Details").font(.subheadline.weight(.bold)).foregroundStyle(Theme.text)
            gridRow("Status", d.online ? "online" : "offline")
            gridRow("Type", d.deviceType ?? "unknown")
            gridRow("Hostname", d.hostname ?? "—")
            gridRow("IP", d.ip)
            gridRow("MAC", d.mac)
            gridRow("Vendor", d.vendor ?? "—")
            gridRow("Brand", d.brand ?? "—")
            gridRow("Model", d.model ?? "—")
            gridRow("OS", d.osGuess ?? "—")
            gridRow("Protocols", d.protocols ?? "—")
            gridRow("Risk", "\(Int(d.riskScore))")
            gridRow("Anomaly", "\(Int(d.anomalyValue))")
            gridRow(
                "Baseline",
                d.baselinePortsJson?.isEmpty == false
                    ? (d.baselinePortsJson ?? "—")
                    : (d.isTrusted ? "not captured yet" : "—")
            )
            gridRow("First seen", d.firstSeen)
            gridRow("Last seen", d.lastSeen)
        }
    }

    private func gridRow(_ k: String, _ v: String) -> some View {
        HStack {
            Text(k).font(.caption).foregroundStyle(Theme.muted).frame(width: 90, alignment: .leading)
            Text(v).font(.caption.weight(.semibold)).foregroundStyle(Theme.text)
            Spacer()
        }
    }

    private var dispositionCard: some View {
        let d = current.asDevice
        return VStack(alignment: .leading, spacing: 8) {
            Text("Disposition").font(.subheadline.weight(.bold)).foregroundStyle(Theme.text)
            Text(d.isTrusted ? "Trusted" : (d.isKnown ? "Known / guest" : "Unknown — choose an action"))
                .font(.caption)
                .foregroundStyle(Theme.muted)
            HStack(spacing: 8) {
                Button("Trust") { Task { await state.disposition(d, action: "trust"); await reload() } }
                    .buttonStyle(PrimaryButtonStyle())
                Button("Guest") { Task { await state.disposition(d, action: "guest"); await reload() } }
                    .buttonStyle(PrimaryButtonStyle(filled: false))
                Button("Block") { Task { await state.disposition(d, action: "block"); await reload() } }
                    .buttonStyle(DangerButtonStyle())
            }
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Theme.surface)
        .clipShape(RoundedRectangle(cornerRadius: 12))
    }

    private var toolsCard: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Tools").font(.subheadline.weight(.bold)).foregroundStyle(Theme.text)
            HStack(spacing: 8) {
                Button("Ping") { Task { await runTool("ping") } }.buttonStyle(PrimaryButtonStyle(filled: false))
                Button("Traceroute") { Task { await runTool("traceroute") } }.buttonStyle(PrimaryButtonStyle(filled: false))
                Button("Wake-on-LAN") { Task { await runTool("wol") } }.buttonStyle(PrimaryButtonStyle(filled: false))
            }
        }
    }

    private var firewallCard: some View {
        let d = current.asDevice
        return VStack(alignment: .leading, spacing: 8) {
            Text("Firewall").font(.subheadline.weight(.bold)).foregroundStyle(Theme.text)
            HStack(spacing: 8) {
                Button("Block IP") { Task { await state.firewall(action: "block_ip", device: d, target: d.ip) } }
                    .buttonStyle(DangerButtonStyle())
            }
            HStack(spacing: 8) {
                Button("Quarantine") { Task { await state.firewall(action: "quarantine_mac", device: d, target: d.mac) } }
                    .buttonStyle(DangerButtonStyle())
                Button("Unquarantine") { Task { await state.firewall(action: "unquarantine_mac", device: d, target: d.mac) } }
                    .buttonStyle(PrimaryButtonStyle(filled: false))
            }
            HStack(spacing: 8) {
                Button("Pause") { Task { await state.firewall(action: "pause_mac", device: d, target: d.mac) } }
                    .buttonStyle(DangerButtonStyle())
                Button("Unpause") { Task { await state.firewall(action: "unpause_mac", device: d, target: d.mac) } }
                    .buttonStyle(PrimaryButtonStyle(filled: false))
            }
        }
    }

    private var portsCard: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Open ports").font(.subheadline.weight(.bold)).foregroundStyle(Theme.text)
            let open = (detail?.exposures ?? []).filter(\.open)
            if open.isEmpty {
                Text("None inventoried yet").font(.caption).foregroundStyle(Theme.muted)
            } else {
                ForEach(open) { e in
                    Text("\(e.port)/\(e.protocolName) (\(e.serviceName ?? "unknown")) · \(e.severity)")
                        .font(.caption)
                        .foregroundStyle(Theme.muted)
                }
            }
        }
    }

    private var eventsCard: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Recent events").font(.subheadline.weight(.bold)).foregroundStyle(Theme.text)
            let rows = detail?.recentEvents ?? []
            if rows.isEmpty {
                Text("No events").font(.caption).foregroundStyle(Theme.muted)
            } else {
                ForEach(rows.prefix(10)) { e in
                    VStack(alignment: .leading, spacing: 2) {
                        Text(e.eventType).font(.caption.weight(.bold)).foregroundStyle(Theme.text)
                        Text(e.message).font(.caption2).foregroundStyle(Theme.muted)
                    }
                }
            }
        }
    }

    private func reload() async {
        loading = true
        defer { loading = false }
        if let d = await state.loadDeviceDetail(id: deviceId) {
            detail = d
            displayName = d.displayName ?? ""
            owner = d.owner ?? ""
        } else {
            displayName = seed.displayName ?? ""
            owner = seed.owner ?? ""
        }
    }

    private func runTool(_ tool: String) async {
        if let result = await state.runTool(deviceId: deviceId, tool: tool) {
            toolOutput = "\(result.summary)\n\n\(result.output)"
        }
    }
}
