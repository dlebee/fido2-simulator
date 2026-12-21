import Foundation
import SwiftUI
import AppKit

/// Bench polls the simulator and applies the person's commands.
@MainActor
final class Bench: ObservableObject {
    @Published var keys: [KeyState] = []
    @Published var dir: String
    @Published var problem: String?
    private var client: ControlClient
    private var timer: Timer?
    private let queue = DispatchQueue(label: "control")

    init(dir: String) {
        self.dir = dir
        client = ControlClient(dir: dir)
    }

    func start() {
        timer?.invalidate()
        refresh()
        timer = Timer.scheduledTimer(withTimeInterval: 0.4, repeats: true) { [weak self] _ in
            Task { @MainActor in self?.refresh() }
        }
    }

    func setDir(_ d: String) {
        dir = d
        client = ControlClient(dir: d)
        UserDefaults.standard.set(d, forKey: "dir")
        keys = []
        refresh()
    }

    func refresh() { run(["action": "state"]) }

    func run(_ cmd: [String: Any]) {
        let c = client
        queue.async {
            let result = Result { try c.send(cmd) }
            Task { @MainActor in
                switch result {
                case .success(let st):
                    let was = Set(self.keys.filter { $0.asking }.map { $0.id })
                    self.keys = st.keys ?? []
                    self.problem = nil
                    // A request that needs an answer brings the window to the front.
                    if self.keys.contains(where: { $0.asking && !was.contains($0.id) }) {
                        NSApp.activate(ignoringOtherApps: true)
                        NSApp.windows.first?.makeKeyAndOrderFront(nil)
                    }
                case .failure(let e):
                    if (cmd["action"] as? String) == "state" {
                        self.problem = e.localizedDescription
                    } else {
                        self.problem = e.localizedDescription
                        self.refresh()
                    }
                }
            }
        }
    }

    func plug(_ k: KeyState, _ on: Bool) { run(["action": "plug", "id": k.id, "on": on]) }
    func auto(_ k: KeyState, _ on: Bool) { run(["action": "auto", "id": k.id, "on": on]) }
    func rename(_ k: KeyState, _ name: String) { run(["action": "rename", "id": k.id, "name": name]) }
    func setPIN(_ k: KeyState, _ pin: String) { run(["action": "pin", "id": k.id, "pin": pin]) }
    func reset(_ k: KeyState) { run(["action": "reset", "id": k.id]) }
    func remove(_ k: KeyState) { run(["action": "remove", "id": k.id]) }
    func mode(_ k: KeyState, _ m: String) { run(["action": "mode", "id": k.id, "mode": m]) }
    func approve(_ k: KeyState, _ on: Bool) { run(["action": "approve", "id": k.id, "on": on]) }
    func tokenLifetime(_ k: KeyState, _ v: String) { run(["action": "token", "id": k.id, "tokenLifetime": v]) }
    func addKey() { run(["action": "add"]) }
}
