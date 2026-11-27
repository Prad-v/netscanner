import SwiftUI

struct TimelineView: View {
    @EnvironmentObject private var state: AppState

    var body: some View {
        NavigationStack {
            List {
                if state.timeline.isEmpty {
                    Text("No timeline items yet — run discovery.")
                        .foregroundStyle(Theme.muted)
                        .listRowBackground(Theme.surface)
                } else {
                    ForEach(state.timeline) { item in
                        VStack(alignment: .leading, spacing: 4) {
                            Text("\(item.kind) · \(item.title)")
                                .font(.subheadline.weight(.semibold))
                                .foregroundStyle(Theme.text)
                            Text(item.detail)
                                .font(.caption)
                                .foregroundStyle(Theme.muted)
                            Text(item.createdAt)
                                .font(.caption2)
                                .foregroundStyle(Theme.muted.opacity(0.8))
                        }
                        .listRowBackground(Theme.surface)
                    }
                }
            }
            .scrollContentBackground(.hidden)
            .background(Theme.bg.ignoresSafeArea())
            .navigationTitle("Timeline")
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button("Refresh") { Task { await state.loadTimeline() } }
                }
            }
            .task { await state.loadTimeline() }
            .refreshable { await state.loadTimeline() }
        }
    }
}
