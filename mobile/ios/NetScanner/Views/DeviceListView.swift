import SwiftUI

struct DeviceListView: View {
    @EnvironmentObject private var state: AppState

    var body: some View {
        NavigationStack {
            VStack(spacing: 0) {
                ConnectivityBanner()
                filters
                List {
                    ForEach(state.filteredDevices) { device in
                        NavigationLink {
                            DeviceDetailView(deviceId: device.id, seed: device)
                        } label: {
                            DeviceRow(device: device)
                        }
                        .listRowBackground(Theme.card)
                        .listRowSeparatorTint(Theme.border)
                        .swipeActions(edge: .trailing, allowsFullSwipe: false) {
                            Button(device.isTrusted ? "Untrust" : "Trust") {
                                Task { await state.trust(device) }
                            }
                            .tint(Theme.accent)
                            Button("Block") {
                                Task { await state.firewall(action: "block_ip", device: device, target: device.ip) }
                            }
                            .tint(Theme.danger)
                        }
                    }
                }
                .listStyle(.plain)
                .scrollContentBackground(.hidden)
                .refreshable { await state.refresh() }
                .overlay {
                    if state.filteredDevices.isEmpty {
                        if state.isLoading {
                            ProgressView().tint(Theme.accent)
                        } else {
                            Text("No devices").foregroundStyle(Theme.muted)
                        }
                    }
                }
            }
            .background(Theme.bg.ignoresSafeArea())
            .navigationTitle("Devices")
            .navigationBarTitleDisplayMode(.inline)
        }
    }

    private var filters: some View {
        VStack(spacing: 8) {
            TextField("Search name, IP, MAC, vendor…", text: $state.query)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .padding(10)
                .background(Theme.surface)
                .overlay(RoundedRectangle(cornerRadius: 10).stroke(Theme.border))
                .clipShape(RoundedRectangle(cornerRadius: 10))
                .foregroundStyle(Theme.text)

            HStack {
                Picker("Status", selection: $state.deviceFilter) {
                    ForEach(DeviceFilter.allCases) { f in
                        Text(f.label).tag(f)
                    }
                }
                .pickerStyle(.menu)
                .tint(Theme.accent)

                Picker("Type", selection: $state.typeFilter) {
                    Text("All types").tag("all")
                    ForEach(state.deviceTypes, id: \.self) { t in
                        Text(t).tag(t)
                    }
                }
                .pickerStyle(.menu)
                .tint(Theme.accent)

                Spacer()
                Text("\(state.filteredDevices.count)/\(state.devices.count)")
                    .font(.caption2)
                    .foregroundStyle(Theme.muted)
            }
        }
        .padding(12)
    }
}

private struct DeviceRow: View {
    let device: Device

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack {
                Text("\(device.online ? "●" : "○") \(device.label)")
                    .font(.subheadline.weight(.bold))
                    .foregroundStyle(Theme.text)
                Spacer()
                Text("R \(Int(device.riskScore)) · A \(Int(device.anomalyValue))")
                    .font(.caption.weight(.bold))
                    .foregroundStyle(
                        device.anomalyValue >= 40 || device.riskScore >= 60 ? Theme.danger : Theme.muted
                    )
            }
            Text("\(device.ip) · \(device.deviceType ?? "unknown") · \(device.vendor ?? "—")")
                .font(.caption)
                .foregroundStyle(Theme.muted)
            Text(statusLine)
                .font(.caption2)
                .foregroundStyle(Theme.muted)
        }
        .padding(.vertical, 4)
    }

    private var statusLine: String {
        var parts: [String] = []
        if let owner = device.owner, !owner.isEmpty { parts.append(owner) }
        if device.isTrusted { parts.append("trusted") }
        else if device.isKnown { parts.append("known") }
        else { parts.append("unknown") }
        if device.anomalyValue >= 40 { parts.append("anomaly") }
        if let os = device.osGuess { parts.append(os) }
        return parts.joined(separator: " · ")
    }
}
