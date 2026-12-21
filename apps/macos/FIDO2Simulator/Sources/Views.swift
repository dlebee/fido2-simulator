import SwiftUI

struct KeyGlyph: View {
    var tint: Color = .white
    var body: some View {
        Image(systemName: "key.horizontal.fill").font(.system(size: 17, weight: .semibold)).foregroundStyle(tint)
    }
}

struct Chip: View {
    let key: KeyState
    var body: some View {
        let (text, fg, bg): (String, Color, Color) = {
            switch key.state {
            case "unplugged": return ("Unplugged", Theme.muted, Theme.accentSoft)
            case "idle": return ("Plugged in", Theme.ok, Theme.accentSoft)
            case "in use": return ("In use", .white, Theme.accent)
            default: return ("Waiting for you to confirm", Theme.warn, Theme.warnSoft)
            }
        }()
        Text(text).font(.system(size: 12, weight: .semibold)).foregroundStyle(fg)
            .padding(.horizontal, 10).padding(.vertical, 4).background(Capsule().fill(bg))
    }
}

struct Pips: View {
    let n: Int
    var body: some View {
        HStack(spacing: 4) {
            ForEach(0..<8, id: \.self) { i in
                Circle().fill(i < n ? (n <= 3 ? Theme.bad : Theme.ok) : Theme.line).frame(width: 9, height: 9)
            }
        }
    }
}

struct Switch: View {
    let on: Bool
    let action: (Bool) -> Void
    var body: some View {
        Toggle("", isOn: Binding(get: { on }, set: { action($0) })).labelsHidden().toggleStyle(.switch).tint(Theme.ok)
    }
}

struct KeyCard: View {
    let key: KeyState
    @ObservedObject var bench: Bench
    @State private var reveal = false
    @State private var editing = false
    @State private var draft = ""
    @State private var changingPIN = false
    @State private var newPIN = ""
    @State private var confirmReset = false
    @State private var confirmRemove = false

    private var active: Bool { key.state == "in use" || key.state == "waiting for confirm" }
    private var ring: Color { key.state == "waiting for confirm" ? Theme.warn : Theme.accent }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 12) {
                RoundedRectangle(cornerRadius: 11).fill(Theme.accentSoft).frame(width: 40, height: 40)
                    .overlay(Image(systemName: "key.horizontal.fill").foregroundStyle(Theme.accent))
                if editing {
                    TextField("Name", text: $draft).textFieldStyle(.roundedBorder).frame(maxWidth: 180)
                        .onSubmit { bench.rename(key, draft); editing = false }
                } else {
                    Text(key.name).font(.system(size: 17, weight: .semibold)).foregroundStyle(Theme.ink)
                        .onTapGesture { draft = key.name; editing = true }.help("Click to rename")
                }
                Spacer()
                Chip(key: key)
            }
            Text(key.what.isEmpty ? " " : (key.state == "waiting for confirm" ? "Waiting to confirm: " : "Working: ") + key.what)
                .font(.system(size: 13, weight: .semibold)).foregroundStyle(ring).lineLimit(1)

            row("Plugged in") { Switch(on: key.plugged) { bench.plug(key, $0) } }
            row("Confirm") {
                HStack { Switch(on: key.auto) { bench.auto(key, $0) }
                    Text(key.auto ? "Automatic" : "Ask me each time").font(.system(size: 13)).foregroundStyle(Theme.muted) }
            }
            row("PIN") {
                HStack(spacing: 10) {
                    Text(reveal ? key.pin : "••••").font(.system(size: 15, design: .monospaced)).foregroundStyle(Theme.ink)
                    Button(reveal ? "Hide" : "Reveal") { reveal.toggle() }.buttonStyle(.link)
                    Button("Change") { newPIN = ""; changingPIN = true }.buttonStyle(.link)
                }
            }
            row("Tries left") { HStack(spacing: 8) { Pips(n: key.retries); Text("\(key.retries)").font(.system(size: 13)).foregroundStyle(Theme.muted) } }

            VStack(alignment: .leading, spacing: 3) {
                if key.log.isEmpty {
                    Text("Nothing yet.").foregroundStyle(Theme.muted).opacity(0.7)
                } else {
                    ForEach(Array(key.log.suffix(6).reversed())) { l in
                        (Text(l.time, style: .time).bold().foregroundColor(Theme.ink) + Text("  " + l.text)).foregroundColor(Theme.muted)
                    }
                }
            }
            .font(.system(size: 12.5)).frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal, 12).padding(.vertical, 9).background(RoundedRectangle(cornerRadius: 12).fill(Theme.bg))

            HStack {
                Spacer()
                Button("Reset key") { confirmReset = true }
                Button("Remove", role: .destructive) { confirmRemove = true }
            }
        }
        .padding(18)
        .background(RoundedRectangle(cornerRadius: 18).fill(Theme.panel))
        .overlay(RoundedRectangle(cornerRadius: 18).stroke(active ? ring : Theme.line, lineWidth: active ? 1.5 : 1))
        .overlay(Pulse(active: active, color: ring))
        .shadow(color: .black.opacity(0.08), radius: 14, y: 6)
        .opacity(key.plugged ? 1 : 0.72)
        .animation(.easeInOut(duration: 0.2), value: key.plugged)
        .alert("Change PIN", isPresented: $changingPIN) {
            TextField("New PIN (4 to 63 characters)", text: $newPIN)
            Button("Change") { bench.setPIN(key, newPIN) }
            Button("Cancel", role: .cancel) {}
        }
        .confirmationDialog("Wipe this key's credentials?", isPresented: $confirmReset) {
            Button("Reset key", role: .destructive) { bench.reset(key) }
        }
        .confirmationDialog("Remove this key?", isPresented: $confirmRemove) {
            Button("Remove", role: .destructive) { bench.remove(key) }
        }
    }

    private func row<C: View>(_ label: String, @ViewBuilder _ content: () -> C) -> some View {
        HStack(spacing: 10) {
            Text(label).font(.system(size: 13)).foregroundStyle(Theme.muted).frame(width: 84, alignment: .leading)
            content()
            Spacer(minLength: 0)
        }
    }
}

/// Pulse is the live ring around the card of the key that is being used.
struct Pulse: View {
    let active: Bool
    let color: Color
    var body: some View {
        TimelineView(.animation(minimumInterval: 1.0 / 30, paused: !active)) { ctx in
            let t = ctx.date.timeIntervalSinceReferenceDate.truncatingRemainder(dividingBy: 1.4) / 1.4
            RoundedRectangle(cornerRadius: 18 + 2 * t)
                .stroke(color, lineWidth: 2)
                .scaleEffect(1 + 0.03 * t)
                .opacity(active ? 0.9 * (1 - t) : 0)
        }
        .allowsHitTesting(false)
    }
}

struct RootView: View {
    @StateObject var bench: Bench
    @State private var dirDraft = ""
    init(dir: String) { _bench = StateObject(wrappedValue: Bench(dir: dir)) }

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 14) {
                RoundedRectangle(cornerRadius: 12).fill(Theme.gradient).frame(width: 44, height: 44).overlay(KeyGlyph())
                VStack(alignment: .leading, spacing: 2) {
                    Text("FIDO2 Simulator").font(.system(size: 22, weight: .bold)).foregroundStyle(Theme.ink)
                    Text("Software security keys for testing. Plug them in and out like real ones.").font(.system(size: 13)).foregroundStyle(Theme.muted)
                }
                Spacer()
                Button { bench.addKey() } label: { Text("Add key").fontWeight(.semibold).padding(.horizontal, 6) }
                    .buttonStyle(.borderedProminent).tint(Theme.accent).disabled(bench.problem != nil && bench.keys.isEmpty)
            }
            .padding(.horizontal, 24).padding(.top, 22).padding(.bottom, 10)

            if let p = bench.problem, bench.keys.isEmpty {
                VStack(spacing: 12) {
                    Image(systemName: "powerplug").font(.system(size: 34)).foregroundStyle(Theme.muted)
                    Text(p).foregroundStyle(Theme.ink)
                    Text("Start it with  fido2-simulator -dir \(bench.dir)").font(.system(size: 12, design: .monospaced)).foregroundStyle(Theme.muted).textSelection(.enabled)
                    HStack {
                        TextField("Folder", text: $dirDraft).textFieldStyle(.roundedBorder).frame(width: 320)
                        Button("Use this folder") { bench.setDir((dirDraft as NSString).expandingTildeInPath) }
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .onAppear { dirDraft = bench.dir }
            } else {
                ScrollView {
                    if let p = bench.problem { Text(p).foregroundStyle(Theme.bad).padding(.bottom, 6) }
                    LazyVGrid(columns: [GridItem(.adaptive(minimum: 360), spacing: 18, alignment: .top)], spacing: 18) {
                        ForEach(bench.keys) { k in KeyCard(key: k, bench: bench) }
                    }
                    .padding(.horizontal, 24).padding(.bottom, 28).padding(.top, 8)
                }
            }
            HStack {
                Image(systemName: "folder").foregroundStyle(Theme.muted)
                Text(bench.dir).font(.system(size: 11.5, design: .monospaced)).foregroundStyle(Theme.muted).lineLimit(1).truncationMode(.middle)
                Spacer()
            }
            .padding(.horizontal, 24).padding(.vertical, 8)
        }
        .background(Theme.bg)
        .task { bench.start() }
    }
}
