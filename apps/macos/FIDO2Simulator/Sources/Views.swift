import SwiftUI

// A small utility window: one slim row per key, stacked in one column.
// Details (confirmation mode, PIN, log, reset) sit behind a chevron; a pending
// request shows inline on the row with Approve and Deny.

struct StatusDot: View {
    let key: KeyState
    var body: some View {
        let c: Color = {
            switch key.state {
            case "unplugged": return Theme.line
            case "idle": return Theme.ok
            case "in use": return Theme.accent
            default: return Theme.warn
            }
        }()
        TimelineView(.animation(minimumInterval: 1.0 / 20, paused: !(key.state == "in use" || key.state == "waiting for confirm"))) { ctx in
            let live = key.state == "in use" || key.state == "waiting for confirm"
            let t = ctx.date.timeIntervalSinceReferenceDate.truncatingRemainder(dividingBy: 1.2) / 1.2
            Circle().fill(c).frame(width: 9, height: 9)
                .overlay(Circle().stroke(c, lineWidth: 2).scaleEffect(1 + 1.4 * t).opacity(live ? 0.8 * (1 - t) : 0))
        }
        .frame(width: 14, height: 14)
        .help(key.state)
    }
}

struct KeyRow: View {
    let key: KeyState
    @ObservedObject var bench: Bench
    @State private var open = false
    @State private var reveal = false
    @State private var editing = false
    @State private var draft = ""
    @State private var changingPIN = false
    @State private var newPIN = ""
    @State private var confirmReset = false
    @State private var confirmRemove = false

    private var active: Bool { key.state == "in use" || key.state == "waiting for confirm" }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 8) {
                StatusDot(key: key)
                if editing {
                    TextField("Name", text: $draft).textFieldStyle(.roundedBorder).font(.system(size: 12.5))
                        .onSubmit { bench.rename(key, draft); editing = false }
                } else {
                    Text(key.name).font(.system(size: 13, weight: .semibold)).foregroundStyle(Theme.ink).lineLimit(1)
                        .onTapGesture(count: 2) { draft = key.name; editing = true }.help("Double-click to rename")
                }
                Spacer(minLength: 4)
                Text(reveal ? key.pin : "••••").font(.system(size: 11.5, design: .monospaced)).foregroundStyle(Theme.muted)
                Button { reveal.toggle() } label: { Image(systemName: reveal ? "eye.slash" : "eye").font(.system(size: 11)) }
                    .buttonStyle(.plain).foregroundStyle(Theme.muted).help(reveal ? "Hide PIN" : "Show PIN")
                Text("\(key.retries)").font(.system(size: 11.5, weight: .medium)).foregroundStyle(key.retries <= 3 ? Theme.bad : Theme.muted)
                    .help("PIN tries left").frame(minWidth: 10)
                Toggle("", isOn: Binding(get: { key.plugged }, set: { bench.plug(key, $0) })).labelsHidden().toggleStyle(.switch).controlSize(.mini).tint(Theme.ok)
                    .help(key.plugged ? "Plugged in" : "Unplugged")
                Button { withAnimation(.easeInOut(duration: 0.15)) { open.toggle() } } label: {
                    Image(systemName: "chevron.right").font(.system(size: 10, weight: .semibold)).rotationEffect(.degrees(open ? 90 : 0))
                }.buttonStyle(.plain).foregroundStyle(Theme.muted)
            }
            .padding(.horizontal, 10).frame(height: 36)

            if key.asking {
                HStack(spacing: 8) {
                    Text("Credential request — approve to use this key" + (key.what.isEmpty ? "" : ": " + key.what))
                        .font(.system(size: 11.5)).foregroundStyle(Theme.warn).lineLimit(2)
                    Spacer(minLength: 4)
                    Button("Deny") { bench.approve(key, false) }.controlSize(.small)
                    Button("Approve") { bench.approve(key, true) }.controlSize(.small).buttonStyle(.borderedProminent).tint(Theme.accent)
                }
                .padding(.horizontal, 10).padding(.bottom, 7)
            } else if active && !key.what.isEmpty {
                Text(key.what).font(.system(size: 11.5)).foregroundStyle(Theme.accent).padding(.horizontal, 10).padding(.bottom, 6).lineLimit(1)
            }

            if open { details }
        }
        .background(RoundedRectangle(cornerRadius: 10).fill(Theme.panel))
        .overlay(RoundedRectangle(cornerRadius: 10).stroke(active ? (key.state == "waiting for confirm" ? Theme.warn : Theme.accent) : Theme.line, lineWidth: active ? 1.5 : 1))
        .opacity(key.plugged ? 1 : 0.7)
        .onChange(of: key.asking) { asking in if asking { open = true } }
        .alert("Change PIN", isPresented: $changingPIN) {
            TextField("New PIN (4 to 63 characters)", text: $newPIN)
            Button("Change") { bench.setPIN(key, newPIN) }
            Button("Cancel", role: .cancel) {}
        }
        .confirmationDialog("Wipe this key's credentials?", isPresented: $confirmReset) { Button("Reset key", role: .destructive) { bench.reset(key) } }
        .confirmationDialog("Remove this key?", isPresented: $confirmRemove) { Button("Remove", role: .destructive) { bench.remove(key) } }
    }

    private var details: some View {
        VStack(alignment: .leading, spacing: 7) {
            Divider()
            HStack(spacing: 8) {
                Text("Confirm").font(.system(size: 11.5)).foregroundStyle(Theme.muted).frame(width: 52, alignment: .leading)
                Picker("", selection: Binding(get: { key.auto ? "auto" : key.mode }, set: { v in
                    if v == "auto" { bench.auto(key, true) } else { if key.auto { bench.auto(key, false) }; bench.mode(key, v) }
                })) {
                    Text("On screen").tag("screen")
                    Text("Touch ID").tag("touchid")
                    Text("Auto").tag("auto")
                }.pickerStyle(.segmented).labelsHidden().controlSize(.small)
            }
            HStack(spacing: 8) {
                Text("Token").font(.system(size: 11.5)).foregroundStyle(Theme.muted).frame(width: 52, alignment: .leading)
                Picker("", selection: Binding(get: { key.tokenLifetime }, set: { bench.tokenLifetime(key, $0) })) {
                    Text("30 s").tag("30s"); Text("1 min").tag("1m"); Text("5 min").tag("5m"); Text("10 min").tag("10m"); Text("Until unplugged").tag("unplugged")
                }.labelsHidden().controlSize(.small).frame(maxWidth: 150)
                Circle().fill(key.tokenActive ? Theme.ok : Theme.line).frame(width: 7, height: 7).help(key.tokenActive ? "A PIN token is active" : "No PIN token")
            }
            HStack(spacing: 10) {
                Text("PIN").font(.system(size: 11.5)).foregroundStyle(Theme.muted).frame(width: 52, alignment: .leading)
                Text(reveal ? key.pin : "••••").font(.system(size: 12, design: .monospaced)).foregroundStyle(Theme.ink)
                Button("Change") { newPIN = ""; changingPIN = true }.buttonStyle(.link).font(.system(size: 11.5))
                Spacer()
                Button("Reset") { confirmReset = true }.controlSize(.small)
                Button("Remove", role: .destructive) { confirmRemove = true }.controlSize(.small)
            }
            VStack(alignment: .leading, spacing: 2) {
                if key.log.isEmpty {
                    Text("Nothing yet.").foregroundStyle(Theme.muted).opacity(0.7)
                } else {
                    ForEach(Array(key.log.suffix(5).reversed())) { l in
                        (Text(l.time, style: .time).bold().foregroundColor(Theme.ink) + Text("  " + l.text)).foregroundColor(Theme.muted)
                    }
                }
            }
            .font(.system(size: 11)).frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal, 8).padding(.vertical, 6).background(RoundedRectangle(cornerRadius: 7).fill(Theme.bg))
        }
        .padding(.horizontal, 10).padding(.bottom, 9)
    }
}

struct RootView: View {
    @StateObject var bench: Bench
    @State private var dirDraft = ""
    init(dir: String) { _bench = StateObject(wrappedValue: Bench(dir: dir)) }

    var body: some View {
        VStack(spacing: 8) {
            if let p = bench.problem, bench.keys.isEmpty {
                VStack(spacing: 8) {
                    Text(p).font(.system(size: 12.5)).foregroundStyle(Theme.ink)
                    Text("fido2-simulator -dir \(bench.dir)").font(.system(size: 11, design: .monospaced)).foregroundStyle(Theme.muted).textSelection(.enabled)
                    HStack {
                        TextField("Folder", text: $dirDraft).textFieldStyle(.roundedBorder).font(.system(size: 12))
                        Button("Use") { bench.setDir((dirDraft as NSString).expandingTildeInPath) }.controlSize(.small)
                    }
                }.padding(.vertical, 6).onAppear { dirDraft = bench.dir }
            } else {
                // While disconnected the rows are stale: show them dimmed and inert
                // rather than as if they were the simulator's real state.
                ForEach(bench.keys) { k in KeyRow(key: k, bench: bench).disabled(bench.problem != nil).opacity(bench.problem != nil ? 0.45 : 1) }
                if bench.problem != nil {
                    Text("Disconnected from the simulator, reconnecting…").font(.system(size: 11.5, weight: .medium)).foregroundStyle(Theme.bad)
                        .frame(maxWidth: .infinity).padding(.vertical, 4).background(RoundedRectangle(cornerRadius: 7).fill(Theme.warnSoft))
                }
            }
            HStack {
                Button { bench.addKey() } label: { Label("Add key", systemImage: "plus").font(.system(size: 11.5)) }
                    .buttonStyle(.plain).foregroundStyle(Theme.accent)
                Spacer()
                Text("software keys for testing").font(.system(size: 10.5)).foregroundStyle(Theme.muted)
            }
            .padding(.horizontal, 4)
        }
        .padding(10)
        .frame(width: 360)
        .background(Theme.bg)
        .task { bench.start() }
    }
}
