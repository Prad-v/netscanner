import SwiftUI

@main
struct NetScannerMenuBarApp: App {
    @StateObject private var model = AgentModel()

    var body: some Scene {
        MenuBarExtra("NetScanner", systemImage: "wifi.router") {
            VStack(alignment: .leading, spacing: 8) {
                Text(model.statusLine).font(.headline)
                Text(model.detailLine).font(.caption).foregroundStyle(.secondary)
                Divider()
                Button("Refresh") { Task { await model.refresh() } }
                Button("Open dashboard") { model.openDashboard() }
                if let unknown = model.newestUnknown {
                    Divider()
                    Text("Unknown: \(unknown.label)").font(.caption)
                    Button("Trust") { Task { await model.disposition(unknown.id, action: "trust") } }
                    Button("Block") { Task { await model.disposition(unknown.id, action: "block") } }
                }
                Divider()
                Button("Quit") { NSApplication.shared.terminate(nil) }
            }
            .padding(8)
            .frame(width: 260)
        }
    }
}

@MainActor
final class AgentModel: ObservableObject {
    @Published var statusLine = "NetScanner"
    @Published var detailLine = "Not connected"
    @Published var newestUnknown: DeviceRow?

    private let defaults = UserDefaults.standard

    var baseURL: String {
        get { defaults.string(forKey: "agentURL") ?? "http://127.0.0.1:18080" }
        set { defaults.set(newValue, forKey: "agentURL") }
    }

    var token: String {
        get { defaults.string(forKey: "apiToken") ?? "" }
        set { defaults.set(newValue, forKey: "apiToken") }
    }

    func openDashboard() {
        if let url = URL(string: baseURL) {
            NSWorkspace.shared.open(url)
        }
    }

    func refresh() async {
        do {
            let overview: Overview = try await get("/api/v1/overview")
            statusLine = "\(overview.online_count) online · \(overview.unknown_count) unknown"
            detailLine = overview.subnet ?? baseURL
            let devices: [DeviceRow] = try await get("/api/v1/devices")
            newestUnknown = devices.first(where: { !$0.is_known })
        } catch {
            statusLine = "Offline"
            detailLine = error.localizedDescription
            newestUnknown = nil
        }
    }

    func disposition(_ id: Int, action: String) async {
        struct Body: Encodable { let action: String; let confirm: Bool }
        do {
            let _: DispositionOut = try await post(
                "/api/v1/devices/\(id)/disposition",
                body: Body(action: action, confirm: action != "trust")
            )
            await refresh()
        } catch {
            detailLine = error.localizedDescription
        }
    }

    private func get<T: Decodable>(_ path: String) async throws -> T {
        var req = URLRequest(url: URL(string: baseURL + path)!)
        req.setValue(token, forHTTPHeaderField: "X-API-Token")
        let (data, resp) = try await URLSession.shared.data(for: req)
        guard let http = resp as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
            throw URLError(.badServerResponse)
        }
        return try JSONDecoder().decode(T.self, from: data)
    }

    private func post<T: Decodable, B: Encodable>(_ path: String, body: B) async throws -> T {
        var req = URLRequest(url: URL(string: baseURL + path)!)
        req.httpMethod = "POST"
        req.setValue(token, forHTTPHeaderField: "X-API-Token")
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = try JSONEncoder().encode(body)
        let (data, resp) = try await URLSession.shared.data(for: req)
        guard let http = resp as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
            throw URLError(.badServerResponse)
        }
        return try JSONDecoder().decode(T.self, from: data)
    }
}

struct Overview: Decodable {
    let online_count: Int
    let unknown_count: Int
    let subnet: String?
}

struct DeviceRow: Decodable, Identifiable {
    let id: Int
    let ip: String
    let hostname: String?
    let display_name: String?
    let is_known: Bool
    var label: String { display_name ?? hostname ?? ip }
}

struct DispositionOut: Decodable {
    let message: String
}
