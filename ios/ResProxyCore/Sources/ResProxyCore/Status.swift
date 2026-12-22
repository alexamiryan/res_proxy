// Tunnel status (written by the packet tunnel, read by the app) and the app ↔ tunnel message API.
// Mirrors android/.../vpn/TunnelState.kt.

import Foundation

/// TAILNET_ONLY: the proxy is off and the tunnel runs for the tailnet alone (only Tailscale's ranges are routed).
public enum Phase: String, Codable, Sendable { case DISCONNECTED, CONNECTING, CONNECTED, ROTATING, PROXY_DOWN, ERROR, TAILNET_ONLY, PAUSED }

public struct TunnelStatus: Codable, Equatable, Sendable {
    public var phase: Phase = .DISCONNECTED
    public var profileId: String?
    public var profileName: String?
    public var sessionId: String?
    public var exitIp: String?
    public var latencyMs: Int?
    public var report: ReputationReport?
    public var checking = false
    public var rotationAttempt = 0
    public var message: String?
    public var downBps: Int64 = 0
    public var upBps: Int64 = 0
    public var sessionDown: Int64 = 0
    public var sessionUp: Int64 = 0
    public var connectedAt: Int64 = 0
    /// Name of the WireGuard VPN the proxy connection is chained through, if any.
    public var chainName: String?
    /// Round trip to the VPN server (in-tunnel ping), when chaining.
    public var vpnPingMs: Int?
    /// Round trip to the proxy gateway (through the VPN when chaining).
    public var proxyPingMs: Int?
    /// Round trip to the tailnet exit node, when the chain starts with one.
    public var exitPingMs: Int?
    /// Times the connection was found not to be working and was rebuilt automatically.
    public var repairs = 0
    /// Apps' traffic is held back: the exit IP hasn't passed the reputation check (yet).
    public var trafficBlocked = true
    /// The chain in use (`Chain.id`) and its hops in order (`HopKind` raw values); nil before connecting.
    public var chainId: String?
    public var hops: [String]?
    /// Set when the exit IP didn't pass but traffic is allowed anyway (warn-only, or a VPN / exit-node exit).
    public var ipWarning: String?
    /// The chains site rules send traffic through, besides the active one.
    public var ruleChains: [RuleChainStatus]?
    /// Rule entries the relay couldn't parse and skipped (the rest of the table applies); nil or 0 = none.
    public var rulesSkipped: Int?
    /// PAUSED: when the proxy comes back by itself (ms). Traffic goes direct (the real IP) until then.
    public var pausedUntil: Int64?
    /// CONNECTED as the light Direct tunnel (`AppSettings.directLight`): only the tailnet goes through it, apps use the
    /// phone's own network and IP (checked, warn only). No gate, health loop, kill switch or traffic counters.
    public var light: Bool?

    public init(phase: Phase = .DISCONNECTED, message: String? = nil) { self.phase = phase; self.message = message }

    /// The proxy tunnel runs (connecting, up, down and retrying). Not in tailnet-only mode.
    public var isActive: Bool { phase != .DISCONNECTED && phase != .ERROR && phase != .TAILNET_ONLY && phase != .PAUSED }
}

/// A chain that site rules use (it runs next to the active chain, with its own IP check and gate).
public struct RuleChainStatus: Codable, Equatable, Sendable, Identifiable {
    public var id: String
    public var name: String
    /// Traffic through it is allowed (its IP passed, or warn only).
    public var open = false
    public var exitIp: String?
    public var verdict: Verdict?
    /// Why it's blocked or what to know (refused, failed, bad IP, warn-only warning).
    public var message: String?
    public init(id: String, name: String) { self.id = id; self.name = name }
}

/// Messages from the app to the running tunnel (NETunnelProviderSession.sendProviderMessage), JSON-encoded.
public enum TunnelCommand: String, Codable, Sendable {
    case status
    /// New sticky session (new exit IP) while the TUN stays up.
    case rotate
    /// Provider / location changed in settings: reuse that place's remembered session if alive.
    case applyLocation
    /// Run the reputation check again.
    case recheck
    /// ICMP latency to the given targets, measured from outside the tunnel.
    case ping
    /// Settings were saved (also signalled with a Darwin notification).
    case settingsChanged
    /// Remove this device from the tailnet (the node must run so the coordination server hears it) and forget it.
    case tailnetLogout
    /// The tailnet node's recent log (Diagnostics).
    case tailnetLog
    /// Turn the proxy off; the tunnel keeps running for the tailnet (tailnet-only) if that is on.
    case proxyOff
    /// Turn the proxy on in a tunnel that runs for the tailnet alone.
    case proxyOn
    /// The devices that can be the exit node (needs the tailnet running).
    case exitNodes
    /// Latency, download and upload through the whole chain (uses up to ~35 MB of the exit's traffic).
    case speedTest
    /// Proxy off for `minutes` (traffic direct, the tailnet stays), then back by itself.
    case pause
    /// End a pause now.
    case resume
    /// Send `text` (a resproxy://chain link) to the user's device `peer` over the tailnet; the reply's `text` is why
    /// not, nil when it was delivered. Never logged: the link can hold a VPN key.
    case sendChain
    /// Config pushes the tailnet node received (taken: the reply's `pushes`). Never logged: they hold secrets.
    case takePushes
    /// Tailnet devices whose accept window is open (`pushTargets`; takes 3–10 s).
    case pushTargets
    /// Send a config push (`text`, the payload JSON) to `peer` (a tailnet IP); the reply's `text` is why not, nil when
    /// it was delivered. Never logged.
    case sendPush
    /// Restart the whole tunnel inside the extension (engine, relay, chain, checks) without letting traffic through
    /// meanwhile: the network settings stay applied and the gate stays closed until the new IP is checked.
    case restart
}

public struct TunnelMessage: Codable, Sendable {
    public var cmd: TunnelCommand
    public var targets: [String]?
    /// pause: for how long.
    public var minutes: Int?
    /// sendChain: the device (tailnet IP or name) and the link.
    public var peer: String?
    public var text: String?
    public init(_ cmd: TunnelCommand, targets: [String]? = nil, minutes: Int? = nil, peer: String? = nil, text: String? = nil) {
        self.cmd = cmd; self.targets = targets; self.minutes = minutes; self.peer = peer; self.text = text
    }
}

public struct TunnelReply: Codable, Sendable {
    public var status: TunnelStatus?
    public var pings: [String: Int]?
    public var tailnet: TailnetInfo?
    /// tailnetLog's text, or tailnetLogout's error.
    public var text: String?
    /// exitNodes' answer (nil with `text` = why there is none).
    public var exitNodes: [TailnetExitNode]?
    public var speed: SpeedResult?
    public var pushes: [TailnetPush]?
    public var pushTargets: [PushTarget]?
    public init(status: TunnelStatus? = nil, pings: [String: Int]? = nil, tailnet: TailnetInfo? = nil, text: String? = nil,
                exitNodes: [TailnetExitNode]? = nil, speed: SpeedResult? = nil, pushes: [TailnetPush]? = nil,
                pushTargets: [PushTarget]? = nil) {
        self.status = status; self.pings = pings; self.tailnet = tailnet; self.text = text; self.exitNodes = exitNodes
        self.speed = speed; self.pushes = pushes; self.pushTargets = pushTargets
    }
}

/// A speed test through the chain (the bridge's speedTest).
public struct SpeedResult: Codable, Equatable, Sendable {
    public var latencyMs = 0
    public var downMbps = 0.0
    public var upMbps = 0.0
    public var downBytes: Int64 = 0
    public var upBytes: Int64 = 0
    public var error: String?
    /// When it ran (unix ms) and through which chain.
    public var at: Int64 = 0
    public var chainName = ""
    public init() {}
    // Every key may be missing: the bridge's result has no at / chainName (the synthesized decoder required them, so every
    // test showed "didn't run").
    enum CodingKeys: String, CodingKey { case latencyMs, downMbps, upMbps, downBytes, upBytes, error, at, chainName }
    public init(from d: Decoder) throws {
        let c = try d.container(keyedBy: CodingKeys.self)
        latencyMs = try c.decodeIfPresent(Int.self, forKey: .latencyMs) ?? 0
        downMbps = try c.decodeIfPresent(Double.self, forKey: .downMbps) ?? 0
        upMbps = try c.decodeIfPresent(Double.self, forKey: .upMbps) ?? 0
        downBytes = try c.decodeIfPresent(Int64.self, forKey: .downBytes) ?? 0
        upBytes = try c.decodeIfPresent(Int64.self, forKey: .upBytes) ?? 0
        error = try c.decodeIfPresent(String.self, forKey: .error)
        at = try c.decodeIfPresent(Int64.self, forKey: .at) ?? 0
        chainName = try c.decodeIfPresent(String.self, forKey: .chainName) ?? ""
    }
}

/// Darwin notification names (no payload) between app and tunnel.
public enum Notify {
    public static let settingsChanged = "dev.resproxy.settings-changed"
    public static let apiKeysChanged = "dev.resproxy.apikeys-changed"
    /// The config-push accept window opened or closed (`SharedStore.setAcceptUntil`).
    public static let acceptChanged = "dev.resproxy.accept-changed"

    public static func post(_ name: String) {
        CFNotificationCenterPostNotification(CFNotificationCenterGetDarwinNotifyCenter(), CFNotificationName(name as CFString), nil, nil, true)
    }

    /// Observes `name` for the life of the process; `block` runs on the main queue.
    public static func observe(_ name: String, _ block: @escaping () -> Void) {
        let box = Unmanaged.passRetained(BlockBox(block)).toOpaque()
        CFNotificationCenterAddObserver(CFNotificationCenterGetDarwinNotifyCenter(), box, { _, observer, _, _, _ in
            guard let observer else { return }
            let b = Unmanaged<BlockBox>.fromOpaque(observer).takeUnretainedValue()
            DispatchQueue.main.async { b.block() }
        }, name as CFString, nil, .deliverImmediately)
    }

    final class BlockBox {
        let block: () -> Void
        init(_ b: @escaping () -> Void) { block = b }
    }
}

public func formatBytes(_ b: Int64) -> String {
    let units = ["B", "KB", "MB", "GB", "TB"]
    var v = Double(b), i = 0
    while v >= 1024 && i < units.count - 1 { v /= 1024; i += 1 }
    return i == 0 ? "\(b) B" : String(format: v >= 100 ? "%.0f %@" : "%.1f %@", v, units[i])
}

/// Pause (Home, widget, Control Center, Shortcuts): the proxy off for a while, traffic direct, then back by itself.
public struct PauseRecord: Codable, Equatable, Sendable {
    public var until: Int64
    public init(until: Int64) { self.until = until }

    public static let choices = [5, 15, 60]
    /// 1 minute … 24 hours.
    public static func until(minutes: Int, now: Int64 = nowMs()) -> Int64 { now + Int64(clamp(minutes, 1, 1440)) * 60_000 }

    /// What a (re)connect does: stay paused for the ms left, or connect (nil).
    public static func remaining(_ until: Int64?, now: Int64 = nowMs()) -> Int64? {
        guard let until, until > now else { return nil }
        return until - now
    }
}
