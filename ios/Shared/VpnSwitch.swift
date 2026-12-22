// Turning the tunnel on and off, shared by the app, its App Intents (Shortcuts, Siri) and the widget extension (widget
// buttons, the Control Center control). One copy of the rules:
//   - on-demand off before stopVPNTunnel (else iOS reconnects at once);
//   - includeAllNetworks = kill switch && proxy && not the light Direct tunnel (never for a pause or Direct: everything
//     else goes direct), and a restart when that changes (`lightChanged`);
//   - Disconnect stops everything, the tailnet included (it runs only inside the tunnel, per chain);
//   - wasConnected follows the user's choice.
// Only the app creates the VPN configuration (`allowCreate`): from the background there must already be one.

import Foundation
import NetworkExtension
import ResProxyCore

struct SwitchError: LocalizedError {
    let message: String
    init(_ m: String) { message = m }
    var errorDescription: String? { message }
}

@MainActor
final class VpnSwitch {
    static let shared = VpnSwitch()
    /// The app's bundle id + ".tunnel", also from the widget extension (`<app>.widget`).
    static let tunnelBundleId: String = {
        var id = Bundle.main.bundleIdentifier ?? "dev.resproxy"
        if id.hasSuffix(".widget") { id = String(id.dropLast(7)) }
        return id + ".tunnel"
    }()

    private let store = SharedStore.shared
    private(set) var manager: NETunnelProviderManager?
    private var settings: AppSettings { store.settings() }

    var state: NEVPNStatus { manager?.connection.status ?? .invalid }
    var isActive: Bool { [.connected, .connecting, .reasserting].contains(state) }
    /// The tunnel's last status (phase PAUSED tells the modes apart; TAILNET_ONLY only from an older build).
    var status: TunnelStatus { store.lastStatus() ?? TunnelStatus() }
    var tailnetOnly: Bool { isActive && status.phase == .TAILNET_ONLY }
    var paused: Bool { isActive && status.phase == .PAUSED }
    var proxyActive: Bool { isActive && !tailnetOnly && !paused }

    @discardableResult
    func load() async -> NETunnelProviderManager? {
        let list = (try? await NETunnelProviderManager.loadAllFromPreferences()) ?? []
        manager = list.first { ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == Self.tunnelBundleId } ?? list.first
        return manager
    }

    /// Creates (the app only) or updates the VPN configuration from the current settings.
    @discardableResult
    func save(onDemand: Bool? = nil, proxy: Bool = true, allowCreate: Bool = true) async throws -> NETunnelProviderManager {
        if manager == nil { await load() }
        guard manager != nil || allowCreate else { throw SwitchError("Open ResProxy and connect once first") }
        let s = settings
        let m = manager ?? NETunnelProviderManager()
        let proto = (m.protocolConfiguration as? NETunnelProviderProtocol) ?? NETunnelProviderProtocol()
        proto.providerBundleIdentifier = Self.tunnelBundleId
        proto.serverAddress = "ResProxy"
        // Kill switch: with includeAllNetworks iOS sends nothing outside the tunnel, even while it (re)connects. Not for a
        // pause (proxy off) or Direct: everything but the tailnet goes direct there.
        proto.includeAllNetworks = s.killSwitch && proxy && !s.directLight
        proto.excludeLocalNetworks = s.bypassLan
        proto.disconnectOnSleep = false
        m.protocolConfiguration = proto
        m.localizedDescription = "ResProxy"
        m.isEnabled = true
        let wantOnDemand = onDemand ?? (s.autoConnect && m.isOnDemandEnabled)
        let rule = NEOnDemandRuleConnect()
        rule.interfaceTypeMatch = .any
        m.onDemandRules = [rule]
        m.isOnDemandEnabled = wantOnDemand
        try await m.saveToPreferences()
        try await m.loadFromPreferences()
        manager = m
        return m
    }

    /// Turns ResProxy on (ends a pause). Checks for a provider account are the caller's.
    func connect(allowCreate: Bool = true) async throws {
        if manager == nil { await load() }
        // Already on: nothing to do (saving the configuration could restart the tunnel).
        if proxyActive { return }
        let s = settings
        if (tailnetOnly || paused) && !s.killSwitch {
            // In place: same tunnel, the proxy comes back.
            store.setPausedUntil(nil)
            _ = await send(TunnelMessage(.resume))
            return
        }
        if tailnetOnly || paused { await stopAndWait() }
        store.setPausedUntil(nil)
        let m = try await save(onDemand: s.autoConnect, proxy: true, allowCreate: allowCreate)
        try m.connection.startVPNTunnel(options: ["mode": "proxy" as NSString])
    }

    /// Turns ResProxy off: everything, the tailnet included.
    func disconnect() async {
        store.updateSettings { $0.wasConnected = false }
        store.setPausedUntil(nil)
        if manager == nil { await load() }
        guard let m = manager else { return }
        // On-demand would bring it right back.
        if m.isOnDemandEnabled {
            m.isOnDemandEnabled = false
            try? await m.saveToPreferences()
        }
        m.connection.stopVPNTunnel()
    }

    /// Proxy off for `minutes`, traffic direct with the real IP (the tailnet stays), then back by itself. With the
    /// kill switch on the tunnel restarts without includeAllNetworks (it would block the direct traffic); it comes back
    /// with the next connect from the app.
    func pause(minutes: Int) async throws {
        if manager == nil { await load() }
        // Only a running proxy pauses (a pause from off would turn it on when it ends).
        guard proxyActive || paused else { throw SwitchError("ResProxy isn't on") }
        let until = PauseRecord.until(minutes: minutes)
        if isActive && !settings.killSwitch {
            store.setPausedUntil(until)
            _ = await send(TunnelMessage(.pause, minutes: minutes))
            return
        }
        guard manager != nil else { throw SwitchError("Open ResProxy and connect once first") }
        await stopAndWait()
        // After the stop: a user stop clears the pause.
        store.setPausedUntil(until)
        store.updateSettings(notify: false) { $0.wasConnected = true }
        let m = try await save(onDemand: settings.autoConnect, proxy: false, allowCreate: false)
        try m.connection.startVPNTunnel(options: ["mode": "proxy" as NSString])
    }

    /// Stops the tunnel and waits (up to 20 s: a start before that fails or is lost) until iOS reports it down, keeping on-demand from restarting it meanwhile.
    func stopAndWait() async {
        guard let m = manager else { return }
        if m.isOnDemandEnabled {
            m.isOnDemandEnabled = false
            try? await m.saveToPreferences()
        }
        m.connection.stopVPNTunnel()
        for _ in 0..<200 where m.connection.status != .disconnected && m.connection.status != .invalid {
            try? await Task.sleep(nanoseconds: 100_000_000)
        }
    }

    /// Makes another saved chain the active one (the running tunnel rebuilds on the settings change).
    func selectChain(_ id: String) async {
        guard settings.chains.contains(where: { $0.id == id }), settings.activeChain != id else { return }
        let before = settings
        store.updateSettings { $0.activeChain = id }
        await lightChanged(from: before)
    }

    /// The light Direct tunnel can't run while the configuration still has includeAllNetworks (saved before, e.g. by an
    /// older build or with another chain active): the tunnel then stays full. Restarts it once without.
    func reconcileLight() async {
        if manager == nil { await load() }
        let s = settings
        guard s.killSwitch, s.directLight, proxyActive, status.light != true,
              (manager?.protocolConfiguration as? NETunnelProviderProtocol)?.includeAllNetworks == true else { return }
        await stopAndWait()
        guard let m = try? await save(onDemand: s.autoConnect, proxy: true, allowCreate: false) else { return }
        try? m.connection.startVPNTunnel(options: ["mode": "proxy" as NSString])
    }

    /// The active chain started or stopped running as the light Direct tunnel (`AppSettings.directLight`). With the
    /// kill switch on, includeAllNetworks must follow, and only a restart changes it; without, the tunnel switches by
    /// itself on the settings change.
    func lightChanged(from before: AppSettings) async {
        let s = settings
        guard s.killSwitch, before.directLight != s.directLight else { return }
        if manager == nil { await load() }
        guard proxyActive else { return }
        await stopAndWait()
        guard let m = try? await save(onDemand: s.autoConnect, proxy: true, allowCreate: false) else { return }
        try? m.connection.startVPNTunnel(options: ["mode": "proxy" as NSString])
    }

    /// `timeout`: give up (nil) when the tunnel hasn't answered by then; its late reply is dropped. Completes once.
    func send(_ msg: TunnelMessage, timeout: TimeInterval? = nil) async -> TunnelReply? {
        if manager == nil { await load() }
        guard let session = manager?.connection as? NETunnelProviderSession, isActive,
              let data = try? JSONEncoder().encode(msg) else { return nil }
        return await withCheckedContinuation { cont in
            let once = OnceReply(cont)
            if let timeout {
                DispatchQueue.main.asyncAfter(deadline: .now() + timeout) { once.resume(nil) }
            }
            do {
                try session.sendProviderMessage(data) { reply in
                    once.resume(reply.flatMap { try? JSONDecoder().decode(TunnelReply.self, from: $0) })
                }
            } catch {
                once.resume(nil)
            }
        }
    }
}

/// Resumes a continuation once: the reply or the timeout, whichever comes first.
private final class OnceReply: @unchecked Sendable {
    private let lock = NSLock()
    private var cont: CheckedContinuation<TunnelReply?, Never>?
    init(_ c: CheckedContinuation<TunnelReply?, Never>) { cont = c }
    func resume(_ r: TunnelReply?) {
        lock.lock()
        let c = cont
        cont = nil
        lock.unlock()
        c?.resume(returning: r)
    }
}
