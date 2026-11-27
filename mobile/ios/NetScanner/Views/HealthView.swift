import SwiftUI

struct HealthView: View {
    @EnvironmentObject private var state: AppState

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    if let report = state.healthReport {
                        Text(report.summary)
                            .font(.headline)
                            .foregroundStyle(Theme.text)
                        Text(report.markdown)
                            .font(.system(.caption, design: .monospaced))
                            .foregroundStyle(Theme.muted)
                            .padding(12)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(Theme.surface)
                            .clipShape(RoundedRectangle(cornerRadius: 12))
                    } else if state.isLoading {
                        ProgressView().tint(Theme.accent).frame(maxWidth: .infinity).padding()
                    } else {
                        Text("Pull to refresh for a health report.")
                            .foregroundStyle(Theme.muted)
                    }

                    if let o = state.overview {
                        VStack(alignment: .leading, spacing: 6) {
                            Text("WAN").font(.subheadline.weight(.bold)).foregroundStyle(Theme.text)
                            Text(wanLine(o)).font(.caption).foregroundStyle(Theme.muted)
                            Text("IDS · anomaly ≥40: \(o.highAnomalyCount ?? 0) · open IDS findings: \(o.idsOpenFindings ?? 0)")
                                .font(.caption)
                                .foregroundStyle(Theme.muted)
                        }
                        .padding(12)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Theme.surface)
                        .clipShape(RoundedRectangle(cornerRadius: 12))
                    }
                }
                .padding(16)
            }
            .background(Theme.bg.ignoresSafeArea())
            .navigationTitle("Health")
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button("Refresh") { Task { await state.loadHealth() } }
                }
            }
            .task { await state.loadHealth() }
            .refreshable { await state.loadHealth() }
        }
    }

    private func wanLine(_ o: Overview) -> String {
        let up = o.wanUp.map { $0 ? "up" : "down" } ?? "—"
        let dns = o.dnsOk.map { $0 ? "ok" : "fail" } ?? "—"
        let lat = o.wanLatencyMs.map { String(format: "%.0f ms", $0) } ?? "—"
        return "link \(up) · dns \(dns) · latency \(lat)"
    }
}
