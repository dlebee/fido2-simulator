import SwiftUI

@main
struct FIDO2SimulatorApp: App {
    // The folder of the running simulator: the first argument, else the last
    // one used, else ~/.fido2-simulator/keys.
    static let dir: String = {
        if CommandLine.arguments.count > 1, !CommandLine.arguments[1].hasPrefix("-") {
            return (CommandLine.arguments[1] as NSString).expandingTildeInPath
        }
        if let d = UserDefaults.standard.string(forKey: "dir") { return d }
        return NSHomeDirectory() + "/.fido2-simulator/keys"
    }()

    var body: some Scene {
        WindowGroup("FIDO2 Simulator") {
            RootView(dir: FIDO2SimulatorApp.dir)
                .frame(minWidth: 460, minHeight: 420)
        }
        .defaultSize(width: 920, height: 640)
    }
}
