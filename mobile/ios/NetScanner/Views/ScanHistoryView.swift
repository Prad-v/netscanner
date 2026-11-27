import SwiftUI

struct ScanHistoryView: View {
    @EnvironmentObject private var state: AppState

    var body: some View {
        NavigationStack {
            VStack(spacing: 0) {
                ConnectivityBanner()
                HStack(spacing: 8) {
                    Button("Discover") { Task { await state.runDiscovery() } }
                        .buttonStyle(PrimaryButtonStyle())
                    Button("Enrich") { Task { await state.runEnrich() } }
                        .buttonStyle(PrimaryButtonStyle(filled: false))
                    Button("Exposure") { Task { await state.runExposure() } }
                        .buttonStyle(PrimaryButtonStyle(filled: false))
                    Spacer()
                }
                .padding(12)

                List {
                    ForEach(state.scans) { scan in
                        VStack(alignment: .leading, spacing: 4) {
                            HStack {
                                Text(scan.scanType)
                                    .font(.subheadline.weight(.bold))
                                    .foregroundStyle(Theme.text)
                                Spacer()
                                Text(scan.status.uppercased())
                                    .font(.caption2.weight(.bold))
                                    .foregroundStyle(scan.status == "ok" || scan.status == "success" ? Theme.accent : Theme.warn)
                            }
                            Text("\(scan.source) · \(scan.deviceCount) devices")
                                .font(.caption)
                                .foregroundStyle(Theme.muted)
                            if let subnet = scan.subnet, !subnet.isEmpty {
                                Text(subnet).font(.caption2).foregroundStyle(Theme.muted)
                            }
                            Text("started \(scan.startedAt)")
                                .font(.caption2)
                                .foregroundStyle(Theme.muted.opacity(0.8))
                            if let err = scan.errorMessage, !err.isEmpty {
                                Text(err).font(.caption2).foregroundStyle(Theme.danger)
                            }
                        }
                        .padding(.vertical, 4)
                        .listRowBackground(Theme.card)
                        .listRowSeparatorTint(Theme.border)
                    }
                }
                .listStyle(.plain)
                .scrollContentBackground(.hidden)
                .refreshable { await state.refresh() }
                .overlay {
                    if state.scans.isEmpty && !state.isLoading {
                        Text("No scan history").foregroundStyle(Theme.muted)
                    }
                }
            }
            .background(Theme.bg.ignoresSafeArea())
            .navigationTitle("Scan history")
            .navigationBarTitleDisplayMode(.inline)
        }
    }
}
