import Foundation

// The control protocol (docs/CONTROL.md): one JSON command per line over the
// Unix socket <dir>/control.ctl, one JSON answer per line. This file knows
// nothing about the user interface, so another front end can reuse it.

struct LogLine: Decodable, Identifiable {
    let time: Date
    let text: String
    var id: String { "\(time.timeIntervalSince1970)-\(text)" }
}

struct KeyState: Decodable, Identifiable {
    let id: String
    let name: String
    let state: String     // unplugged, idle, in use, waiting for confirm
    let what: String
    let plugged: Bool
    let auto: Bool
    let asking: Bool
    let mode: String      // touchid or screen
    let touchid: Bool     // Touch ID is available to this simulator
    let tokenLifetime: String // 30s, 1m, 5m, 10m or unplugged
    let tokenActive: Bool
    let pin: String
    let retries: Int
    let log: [LogLine]
}

struct BenchState: Decodable {
    let ok: Bool
    let error: String?
    let dir: String?
    let keys: [KeyState]?
}

enum ControlError: Error, LocalizedError {
    case unreachable(String)
    case refused(String)
    var errorDescription: String? {
        switch self {
        case .unreachable(let m), .refused(let m): return m
        }
    }
}

final class ControlClient: @unchecked Sendable {
    let path: String
    init(dir: String) { path = (dir as NSString).appendingPathComponent("control.ctl") }

    private static let decoder: JSONDecoder = {
        let d = JSONDecoder()
        let frac = ISO8601DateFormatter()
        frac.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        let plain = ISO8601DateFormatter()
        d.dateDecodingStrategy = .custom { dec in
            let s = try dec.singleValueContainer().decode(String.self)
            if let v = frac.date(from: s) ?? plain.date(from: s) { return v }
            throw DecodingError.dataCorrupted(.init(codingPath: dec.codingPath, debugDescription: "date \(s)"))
        }
        return d
    }()

    /// send runs one command and returns the bench state it answers with.
    func send(_ cmd: [String: Any]) throws -> BenchState {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw ControlError.unreachable("no socket") }
        defer { close(fd) }
        var tv = timeval(tv_sec: 2, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(path.utf8)
        guard bytes.count < MemoryLayout.size(ofValue: addr.sun_path) else { throw ControlError.unreachable("path too long") }
        withUnsafeMutableBytes(of: &addr.sun_path) { p in
            for (i, b) in bytes.enumerated() { p[i] = b }
            p[bytes.count] = 0
        }
        let ok = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
        }
        guard ok == 0 else { throw ControlError.unreachable("The simulator is not running here.") }
        var line = try JSONSerialization.data(withJSONObject: cmd)
        line.append(0x0a)
        let sent = line.withUnsafeBytes { write(fd, $0.baseAddress, line.count) }
        guard sent == line.count else { throw ControlError.unreachable("Could not talk to the simulator.") }
        var out = Data()
        var one: UInt8 = 0
        while true {
            let n = read(fd, &one, 1)
            if n <= 0 { throw ControlError.unreachable("The simulator stopped answering.") }
            if one == 0x0a { break }
            out.append(one)
        }
        let st = try ControlClient.decoder.decode(BenchState.self, from: out)
        if !st.ok { throw ControlError.refused(st.error ?? "That did not work.") }
        return st
    }
}
