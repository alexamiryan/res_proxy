// Home / lock screen widget and the Control Center controls (iOS 18). They show what the tunnel last wrote to the App
// Group (status.json, settings.json) and act through the shared intents (Shared/Intents.swift). The tunnel reloads
// them when phase, chain, IP or a pause change.

import AppIntents
import NetworkExtension
import ResProxyCore
import SwiftUI
import WidgetKit

@main
struct ResProxyWidgets: WidgetBundle {
    var body: some Widget {
        StatusWidget()
        if #available(iOS 18.0, *) {
            ProxyControl()
            PauseControl()
        }
    }
}

private enum Colors {
    static let green = Color(red: 0x1E / 255, green: 0x6B / 255, blue: 0x45 / 255)
    static let connected = Color(red: 0x2E / 255, green: 0x9D / 255, blue: 0x5B / 255)
    static let pending = Color(red: 0xE0 / 255, green: 0xA0 / 255, blue: 0x30 / 255)
    static let down = Color(red: 0xD6 / 255, green: 0x45 / 255, blue: 0x45 / 255)
    static let idle = Color(red: 0x8A / 255, green: 0x8F / 255, blue: 0x98 / 255)
}

struct ProxyEntry: TimelineEntry {
    var date = Date()
    var phase: Phase = .DISCONNECTED
    var blocked = false
    var chainName = ""
    var activeChain = ""
    var chains: [ChainEntity] = []
    var exitIp: String?
    var verdict: Verdict?
    var pausedUntil: Date?
    var message: String?
    /// The light Direct tunnel (only the tailnet goes through it).
    var light = false

    /// The proxy runs (the power button's state).
    var on: Bool { [.CONNECTING, .CONNECTED, .ROTATING, .PROXY_DOWN].contains(phase) }

    @MainActor static func load() async -> ProxyEntry {
        let store = SharedStore.shared
        let s = store.settings()
        var st = store.lastStatus() ?? TunnelStatus()
        // status.json can be stale if the tunnel was killed: trust iOS's own state when it says the tunnel is off.
        if let m = await VpnSwitch.shared.load(), [.disconnected, .invalid].contains(m.connection.status) { st = TunnelStatus() }
        var e = ProxyEntry()
        e.phase = st.phase
        e.blocked = st.trafficBlocked
        e.chainName = s.chain.name
        e.activeChain = s.activeChain
        e.chains = s.chains.map(ChainEntity.init)
        e.exitIp = st.exitIp
        e.verdict = st.report?.verdict
        e.pausedUntil = (st.phase == .PAUSED ? st.pausedUntil : nil).map { Date(timeIntervalSince1970: Double($0) / 1000) }
        e.message = st.message
        e.light = st.light == true
        return e
    }

    var color: Color {
        switch phase {
        case .CONNECTED: return blocked ? Colors.pending : Colors.connected
        case .CONNECTING, .ROTATING, .PAUSED: return Colors.pending
        case .PROXY_DOWN, .ERROR: return Colors.down
        case .DISCONNECTED, .TAILNET_ONLY: return Colors.idle
        }
    }

    var label: String {
        switch phase {
        case .DISCONNECTED: return "Off"
        case .TAILNET_ONLY: return "Proxy off · tailnet on"
        case .CONNECTING: return "Connecting…"
        case .CONNECTED: return light ? "Direct" : blocked ? "Traffic blocked" : "Connected"
        case .ROTATING: return "New IP…"
        case .PROXY_DOWN: return blocked ? "Down · blocked" : "Down · direct"
        case .ERROR: return "Failed"
        case .PAUSED: return "Paused · real IP"
        }
    }
}

struct ProxyProvider: TimelineProvider {
    func placeholder(in context: Context) -> ProxyEntry {
        var e = ProxyEntry(); e.phase = .CONNECTED; e.chainName = "Home"; e.exitIp = "203.0.113.7"; e.verdict = .CLEAN; return e
    }

    func getSnapshot(in context: Context, completion: @escaping (ProxyEntry) -> Void) {
        Task { @MainActor in completion(context.isPreview ? placeholder(in: context) : await ProxyEntry.load()) }
    }

    func getTimeline(in context: Context, completion: @escaping (Timeline<ProxyEntry>) -> Void) {
        Task { @MainActor in
            let e = await ProxyEntry.load()
            // The tunnel reloads on changes; a pause's end (it resumes by itself) and a slow refresh as a fallback.
            let next = e.pausedUntil.map { $0.addingTimeInterval(5) } ?? Date().addingTimeInterval(30 * 60)
            completion(Timeline(entries: [e], policy: .after(next)))
        }
    }
}

struct StatusWidget: Widget {
    var body: some WidgetConfiguration {
        StaticConfiguration(kind: "dev.resproxy.status", provider: ProxyProvider()) { e in
            StatusView(e: e).containerBackground(for: .widget) { Color("WidgetBackground") }
        }
        .configurationDisplayName("ResProxy")
        .description("Status, on / off, pause and chains.")
        .supportedFamilies([.systemSmall, .systemMedium, .accessoryRectangular, .accessoryCircular])
    }
}

struct StatusView: View {
    let e: ProxyEntry
    @Environment(\.widgetFamily) private var family

    var body: some View {
        switch family {
        case .accessoryCircular:
            ZStack {
                AccessoryWidgetBackground()
                Image(systemName: e.phase == .PAUSED ? "pause.fill" : e.on ? "lock.shield.fill" : "shield.slash")
            }
            .widgetURL(URL(string: "resproxy://open"))
        case .accessoryRectangular:
            VStack(alignment: .leading, spacing: 1) {
                Text("ResProxy").font(.headline)
                Text(e.label)
                if let until = e.pausedUntil { Text(until, style: .timer) } else if e.on { Text(verbatim: e.chainName).lineLimit(1) }
            }
        case .systemMedium:
            HStack(alignment: .top, spacing: 12) {
                status
                VStack(alignment: .leading, spacing: 6) {
                    ForEach(e.chains.prefix(3), id: \.id) { c in
                        Button(intent: SwitchChainIntent(chain: c)) {
                            Text(verbatim: c.name).font(.caption.weight(.semibold)).lineLimit(1)
                                .frame(maxWidth: .infinity, alignment: .leading)
                        }
                        .tint(c.id == e.activeChain ? Colors.green : .gray)
                    }
                    Spacer(minLength: 0)
                    pauseButton
                }
                .frame(maxWidth: .infinity)
            }
        default:
            status
        }
    }

    private var status: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack {
                Circle().fill(e.color).frame(width: 10, height: 10)
                Text(e.label).font(.caption.weight(.semibold)).lineLimit(1)
            }
            Text(verbatim: e.chainName.isEmpty ? "ResProxy" : e.chainName).font(.headline).lineLimit(1)
            if let until = e.pausedUntil {
                Text("Back in \(Text(until, style: .timer))").font(.caption).foregroundStyle(.secondary)
            } else if e.on, let ip = e.exitIp {
                Text(verbatim: ip).font(.caption.monospaced()).foregroundStyle(.secondary).lineLimit(1).minimumScaleFactor(0.7)
            }
            Spacer(minLength: 0)
            Button(intent: SetProxyIntent(!e.on)) {
                Label(e.phase == .PAUSED ? "Resume" : e.on ? "Turn off" : "Turn on", systemImage: "power")
                    .font(.caption.weight(.semibold)).frame(maxWidth: .infinity)
            }
            .tint(e.on ? Colors.down : Colors.green)
        }
    }

    @ViewBuilder private var pauseButton: some View {
        if e.phase == .PAUSED {
            Button(intent: ConnectIntent()) { Label("Resume", systemImage: "play.fill").font(.caption).frame(maxWidth: .infinity) }
        } else if e.on {
            Button(intent: PauseIntent(minutes: 15)) { Label("Pause 15 min", systemImage: "pause.fill").font(.caption).frame(maxWidth: .infinity) }
        }
    }
}

// MARK: - Control Center (iOS 18)

@available(iOS 18.0, *)
struct ProxyValue: ControlValueProvider {
    var previewValue: Bool { false }

    @MainActor func currentValue() async throws -> Bool {
        let e = await ProxyEntry.load()
        return e.on
    }
}

@available(iOS 18.0, *)
struct ProxyControl: ControlWidget {
    var body: some ControlWidgetConfiguration {
        StaticControlConfiguration(kind: "dev.resproxy.toggle", provider: ProxyValue()) { on in
            ControlWidgetToggle("ResProxy", isOn: on, action: SetProxyIntent()) { isOn in
                Label(isOn ? "On" : "Off", systemImage: isOn ? "lock.shield.fill" : "shield.slash")
            }
            .tint(Colors.connected)
        }
        .displayName("ResProxy")
        .description("Turns the proxy on or off.")
    }
}

@available(iOS 18.0, *)
struct PauseControl: ControlWidget {
    var body: some ControlWidgetConfiguration {
        StaticControlConfiguration(kind: "dev.resproxy.pause") {
            ControlWidgetButton(action: PauseIntent(minutes: 15)) {
                Label("Pause 15 min", systemImage: "pause.circle")
            }
        }
        .displayName("Pause ResProxy")
        .description("Real IP for 15 minutes, then the proxy comes back by itself.")
    }
}
