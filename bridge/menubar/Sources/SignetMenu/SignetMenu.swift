import Foundation
import SwiftUI
import LocalAuthentication

private final class NoRedirect: NSObject, URLSessionTaskDelegate {
    func urlSession(_ session: URLSession, task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest,
                    completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}

private struct Row: Identifiable {
    let id: String
    let task: [String: Any]
    let grant: [String: Any]?
    let review: String
    let fingerprint: Data
}

@MainActor
private final class Wallet: ObservableObject {
    @Published var rows: [Row] = []
    @Published var accounts: [[String: Any]] = []
    @Published var error = ""
    @Published var selected: [String: String] = [:]
    private let session: URLSession = {
        let config = URLSessionConfiguration.ephemeral
        config.connectionProxyDictionary = [:]
        return URLSession(configuration: config, delegate: NoRedirect(), delegateQueue: nil)
    }()
    private let tokenFile = FileManager.default.homeDirectoryForCurrentUser
        .appendingPathComponent(".signet/wallet/owner.token")

    private func call(_ path: String, body: [String: Any]? = nil) async throws -> [String: Any] {
        let token = try String(contentsOf: tokenFile, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines)
        guard !token.isEmpty, !token.contains(where: { $0.isWhitespace }),
              let url = URL(string: "http://127.0.0.1:8091/api/v1/" + path) else { throw Failure.invalid }
        var request = URLRequest(url: url)
        request.setValue("Bearer " + token, forHTTPHeaderField: "Authorization")
        request.timeoutInterval = 10
        if let body {
            request.httpMethod = "POST"
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
            request.httpBody = try JSONSerialization.data(withJSONObject: body)
        }
        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode),
              let value = try JSONSerialization.jsonObject(with: data) as? [String: Any] else { throw Failure.invalid }
        return value
    }

    private enum Failure: Error { case invalid, changed, noCredential }
    private func encode(_ object: Any) throws -> Data {
        try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys, .fragmentsAllowed])
    }
    private func load() async throws -> ([Row], [[String: Any]]) {
        let taskResult = try await call("tasks?state=TASK_STATE_AUTH_REQUIRED")
        let grantResult = try await call("grants")
        let accountResult = try await call("accounts")
        let grants = grantResult["grants"] as? [[String: Any]] ?? []
        let tasks = taskResult["tasks"] as? [[String: Any]] ?? []
        let accounts = accountResult["accounts"] as? [[String: Any]] ?? []
        let rows = try tasks.compactMap { task -> Row? in
            guard let id = task["id"] as? String else { return nil }
            let grant = grants.first { ($0["id"] as? String) == (task["grant_id"] as? String) }
            let complete: [String: Any] = ["task": task, "standing_grant": grant as Any? ?? NSNull()]
            let fingerprint = try encode(complete)
            let pretty = try JSONSerialization.data(withJSONObject: complete, options: [.prettyPrinted, .sortedKeys])
            return Row(id: id, task: task, grant: grant, review: String(decoding: pretty, as: UTF8.self), fingerprint: fingerprint)
        }
        return (rows, accounts)
    }
    func refresh() async {
        do { (rows, accounts) = try await load(); error = "" }
        catch { self.error = "Wallet unavailable; open the owner companion to review." }
    }
    func eligible(_ row: Row) -> [String] {
        accounts.compactMap { account in
            guard let handle = account["handle"] as? String,
                  let operations = account["operations"] as? [String],
                  let op = row.task["op"] as? String, operations.contains(op) else { return nil }
            return handle
        }
    }
    func decide(_ row: Row, action: String) async {
        do {
            let chosen = selected[row.id]
            let auth = LAContext()
            guard try await auth.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics,
                localizedReason: "Confirm the Signet decision you reviewed") else { return }
            let (current, _) = try await load()
            guard let fresh = current.first(where: { $0.id == row.id }), fresh.fingerprint == row.fingerprint else { throw Failure.changed }
            guard row.task["grant_id"] == nil || row.grant != nil else { throw Failure.changed }
            guard row.id.allSatisfy({ $0.isLetter || $0.isNumber || "_-".contains($0) }) else { throw Failure.invalid }
            var body: [String: Any] = [:]
            if action != "deny", row.grant == nil {
                guard let handle = chosen, selected[row.id] == handle, eligible(row).contains(handle) else { throw Failure.noCredential }
                body["credential_handle"] = handle
                if action == "one" { body["limit_calls"] = 1 }
            }
            _ = try await call("tasks/\(row.id)/\(action == "deny" ? "deny" : "approve")", body: body)
            await refresh()
        } catch {
            await refresh()
            self.error = "Decision unavailable or task changed. Refresh and review again."
        }
    }
}

private struct TaskView: View {
    @ObservedObject var wallet: Wallet
    let row: Row
    var body: some View {
        VStack(alignment: .leading) {
            Text("Review the complete request and standing grant:").bold()
            Text(row.review).font(.system(.caption, design: .monospaced)).textSelection(.enabled)
            if row.grant == nil {
                Picker("Credential", selection: Binding(
                    get: { wallet.selected[row.id] ?? "" },
                    set: { wallet.selected[row.id] = $0 })) {
                        Text("Select…").tag("")
                        ForEach(wallet.eligible(row), id: \.self) { Text($0).tag($0) }
                    }
            }
            HStack {
                Button("Deny") { Task { await wallet.decide(row, action: "deny") } }
                Button(row.grant == nil ? "Approve 1 call" : "Approve under grant") {
                    Task { await wallet.decide(row, action: "one") }
                }
                if row.grant == nil {
                    Button("Approve as asked") { Task { await wallet.decide(row, action: "asked") } }
                }
            }
            Divider()
        }
    }
}

private struct MainView: View {
    @ObservedObject var wallet: Wallet
    var body: some View {
        VStack(alignment: .leading) {
            Text("Signet owner review").font(.headline)
            if !wallet.error.isEmpty { Text(wallet.error).foregroundStyle(.red) }
            if wallet.rows.isEmpty { Text("No pending decisions") }
            ScrollView { ForEach(wallet.rows) { TaskView(wallet: wallet, row: $0) } }
            Button("Refresh") { Task { await wallet.refresh() } }
            Button("Quit") { NSApplication.shared.terminate(nil) }
        }.padding().frame(width: 560, height: 650)
          .task { while !Task.isCancelled { await wallet.refresh(); try? await Task.sleep(nanoseconds: 2_000_000_000) } }
    }
}

@main
private struct SignetMenu: App {
    @StateObject private var wallet = Wallet()
    var body: some Scene {
        MenuBarExtra("Signet", systemImage: "lock.shield") {
            MainView(wallet: wallet)
        }.menuBarExtraStyle(.window)
    }
}
