// The packet tunnel's brain — port of android/.../vpn/ProxyVpnService.kt:
//   apps → utun (NEPacketTunnelProvider) → hev-socks5-tunnel → Go relay (gate) → [WireGuard netstack →] proxy
//
// The tunnel's network settings are applied before anything touches the network and stay applied across rotations,
// location and settings changes, repairs and outages, so with the kill switch on traffic is held/dropped, never sent
// direct. Apps only get through once the exit IP passed the reputation check (the relay's gate).

import Foundation
import Network
import NetworkExtension
import ResProxyCore
import UserNotifications
import WidgetKit
import os

private let osLog = Logger(subsystem: "dev.resproxy.tunnel", category: "tunnel")

/// Logs to the unified log (public, so the device console shows it) and to the Diagnostics log in the App Group.
/// Never pass secrets.
enum log {
    static func info(_ s: String) { osLog.notice("\(s, privacy: .public)"); SharedStore.shared.appendLog(s) }
    static func warning(_ s: String) { osLog.warning("\(s, privacy: .public)"); SharedStore.shared.appendLog("WARN " + s) }
}

/// Serializes the critical sections (Kotlin's Mutex.withLock) across suspension points.
@MainActor
final class AsyncLock {
    private var locked = false
    private var waiters: [CheckedContinuation<Void, Never>] = []

    /// Someone holds it (a rebuild or reconnect is under way).
    var busy: Bool { locked }

    func run<T>(_ body: () async throws -> T) async rethrows -> T {
        if locked {
            await withCheckedContinuation { waiters.append($0) }
        } else {
            locked = true
        }
        defer {
            if waiters.isEmpty { locked = false } else { waiters.removeFirst().resume() }
        }
        return try await body()
    }
}

@MainActor
final class TunnelController {
    unowned let provider: NEPacketTunnelProvider
    let store = SharedStore.shared
    private let lock = AsyncLock()
    private let hev = Hev()
    /// This install's tailnet node: its own lifecycle, never touched by repairs, rotations or the proxy turning off.
    let tailnet = TailnetNode()
    /// Site rules: the rule table and the other chains it names (RuleRunner.swift).
    private(set) lazy var rules = RuleRunner(self)
    /// Repair reasons starting with this restart hev; no other repair does.
    private static let engineReason = "tunnel engine"

    private(set) var status = TunnelStatus() { didSet { reloadWidgets() } }
    private var widgetKey = ""

    /// The widget and the Control Center control show phase, chain, IP and pause: reload them when those change
    /// (not on every byte count).
    private func reloadWidgets() {
        let s = status
        let key = "\(s.phase)|\(s.chainId ?? "")|\(s.trafficBlocked)|\(s.exitIp ?? "")|\(s.report?.verdict.rawValue ?? "")|\(s.pausedUntil ?? 0)"
        guard key != widgetKey else { return }
        widgetKey = key
        // After status.json is written (update() saves right after changing the status).
        widgetReload?.cancel()
        widgetReload = Task {
            try? await Task.sleep(nanoseconds: 500_000_000)
            guard !Task.isCancelled else { return }
            store.saveStatus(status)
            WidgetCenter.shared.reloadAllTimelines()
            if #available(iOS 18.0, *) { ControlCenter.shared.reloadAllControls() }
        }
    }
    private var widgetReload: Task<Void, Never>?
    /// The proxy hop's profile; nil when the active chain doesn't end in a proxy.
    private var profile: Profile?
    /// connect() set up a chain (with or without a proxy); false after teardown.
    private var running = false
    /// wg-quick text of the VPN the proxy is reached through, when chaining.
    private var chainConfig: String?
    private var chainParsed: WireGuardConfig?
    /// The VPN couldn't be set up; the upstream must not start without it. `chainError`: why.
    private var chainBroken = false
    private var chainError = ""
    private var upstreamUp = false
    /// The relay port hev must be attached to (the SOCKS front's), 0 = none yet. Upstream readiness (`upstreamUp`) and
    /// packet-engine readiness (`engineReady`) are separate (stability review S1): the proxy can answer our own probes,
    /// which don't use the TUN, while apps have nothing.
    private var relayPort = 0
    private var socksUser = randomId(16)
    private var socksPass = randomId(24)
    private var tunFd: Int32 = -1
    private var settingsApplied = false
    /// The routes in place now send everything into the tunnel (false: a pause, light Direct, or traffic released with
    /// the kill switch off).
    private var capturing = false
    /// iOS stopped the tunnel: whatever was still on its way (a retry, a settings change) must not start it again.
    private var stopped = false

    private var killSwitch = true
    /// Set by the user's Restart: until a new exit IP passed its check, failures block traffic as with the kill
    /// switch on (a restart never unblocks traffic, whatever the setting).
    private var restartHold = false
    private var blocking: Bool { killSwitch || restartHold }
    private var bypassLan = true
    /// Exit IP that passed the check and that the gate was opened for.
    private var cleanIp: String?
    private var gateOpen = false
    /// Bumped whenever the gate closes (and by teardown): a check that began before must not open it for an IP it
    /// never saw (audit A7). `allowTraffic(_:gen:)` with an older value does nothing.
    private var gateGen = 0
    /// Bumped by every teardown: work that began for an earlier connection leaves the current one alone (audit K1).
    private var connGen = 0
    /// Blocked with no clean IP found (bad IP, rotations used up): wait for "New IP" instead of re-checking.
    private var waitingForUser = false
    private var lastCheckKick: Date = .distantPast
    private var checkTask: Task<Void, Never>?
    private var workers: [Task<Void, Never>] = []
    private var chainStartedAt = Date()
    private var lastRepairAt: Date = .distantPast
    private var failedRepairs = 0
    /// Reconnect scheduled after a failure (the tunnel stays on until the user turns it off).
    private var retryTask: Task<Void, Never>?
    private var retries = 0
    private var pathMonitor: NWPathMonitor?
    /// The last path update had a network (offline, a dead VPN handshake says nothing about the server).
    private var online = true
    /// "VPN handshake lost" repairs since the last fresh handshake.
    private var handshakeRepairs = 0
    private var relaysAskedAt = Date.distantPast
    private var reportCache = ReportCache()
    private var settingsDebounce: Task<Void, Never>?

    /// What the running tunnel was built from; a change while connected rebuilds the affected part.
    /// `chain`: the hops before the proxy, DNS and which chain it is; only a rebuild changes those, never a session switch.
    private struct Keys: Equatable { var tun: String; var upstream: String; var chain: String }
    private var builtWith: Keys?
    /// What decides a verdict (Block / Warn only, the threshold, checks on or off) when the IP was last checked.
    private var builtCheck = ""
    private func checkKey(_ s: AppSettings) -> String {
        "\((s.chain.badIpAction ?? .BLOCK).rawValue)|\(s.rotateThreshold.rawValue)|\(s.recheckOnConnect)"
    }

    init(provider: NEPacketTunnelProvider) {
        self.provider = provider
        let s = store.settings()
        killSwitch = s.killSwitch
        bypassLan = s.bypassLan
        Notify.observe(Notify.settingsChanged) { [weak self] in self?.settingsChanged(); self?.tailnet.settingsChanged() }
        Notify.observe(Notify.apiKeysChanged) { [weak self] in self?.apiKeysChanged() }
        Notify.observe(Notify.acceptChanged) { [weak self] in self?.tailnet.acceptChanged() }
        tailnet.onChange = { [weak self] in self?.tailnetChanged() }
        tailnet.bind()
        sendTailnetNames()
        memoryTask = Task { [weak self] in await self?.memoryLoop() }
    }

    // MARK: tailnet-only routes (the light Direct tunnel, a pause)

    /// Only Tailscale's ranges (and hev's fake-IP range, for tailnet names) are routed into the tunnel, or nothing with
    /// the tailnet off; everything else goes direct. No upstream, gate or health loop. (Turning ResProxy off stops
    /// everything: there's no tailnet-only mode of its own any more.)
    private(set) var tailnetOnly = false
    /// Tailnet DNS domains and routes the tailnet-only settings were applied with.
    private var tailnetDnsKey: String?
    /// The last "routes left out on this network" logged (logged when it changes).
    private var localRoutesNote = ""
    /// Accepted subnet routes the proxy-mode settings were applied with (nil: not capturing, or no LAN bypass).
    private var routesKey: String?
    private var memoryTask: Task<Void, Never>?

    /// Hev + the relay's SOCKS front with no upstream, for tailnet targets only (light Direct, a pause).
    private func startTailnetRelay() async {
        do {
            if !hev.running { socksUser = randomId(16); socksPass = randomId(24) }
            let socks = try await Bridge.call("socks", ["user": socksUser, "pass": socksPass, "lanDirect": false])
            guard let port = socks["port"] as? Int else { throw UserError("Relay didn't start") }
            if !(hev.running && hev.socksPort == port) {
                guard tunFd >= 0 else { throw UserError("Couldn't find the tunnel interface") }
                hev.start(fd: tunFd, socksPort: port, user: socksUser, pass: socksPass)
            }
        } catch {
            log.warning("tailnet relay: \(error.localizedDescription)")
            update { $0.message = "Tailnet: \(error.localizedDescription)" }
        }
    }

    // MARK: light Direct (no hops)

    /// The active chain is Direct (`AppSettings.directLight`): the tunnel routes only the tailnet's ranges and accepted
    /// routes, or nothing with the chain's tailnet off (`tailnetOnly` is true too), apps use the phone's own network and IP,
    /// and that IP is checked in the background (warn only). Status phase CONNECTED with `light`.
    private(set) var light = false
    /// The IP last notified as bad (once per IP).
    private var lightWarnedIp: String?

    /// includeAllNetworks (kill switch) is on the configuration: everything would go into a tunnel that routes only the
    /// tailnet, so the light mode can't run until the app restarts the tunnel without it.
    private var includesAllNetworks: Bool {
        (provider.protocolConfiguration as? NETunnelProviderProtocol)?.includeAllNetworks == true
    }

    private func connectLight(started: ((Error?) -> Void)?) async {
        await lock.run {
            guard !stopped else { return }
            await teardown(keepTun: true)
            store.updateSettings(notify: false) { $0.wasConnected = true }
            let s = store.settings()
            let chain = s.chain
            tailnetOnly = true
            light = true
            // Light Direct blocks nothing and opens no gate: a restart's hold ends here.
            restartHold = false
            status = TunnelStatus(phase: .CONNECTED)
            status.light = true
            status.trafficBlocked = false
            status.chainId = chain.id
            status.hops = []
            status.profileId = "chain:" + chain.id
            status.profileName = chain.name
            status.connectedAt = nowMs()
            store.saveStatus(status)
            log.info("connect: chain “\(chain.name)” [direct], light: " + (s.tailnet.enabled ? "only the tailnet goes through the tunnel" : "nothing goes through the tunnel (tailnet off)"))
            await tailnet.useExit("")
            do {
                try await applyTailnetOnlySettings()
            } catch {
                tailnetOnly = false
                light = false
                return fail("Couldn't set up the VPN interface: \(error.localizedDescription)", started)
            }
            started?(nil)
            retries = 0
            startPathMonitor()
            await startTailnetRelay()
            _ = try? await Bridge.call("localDns", ["on": true])
            workers = [Task { await self.lightLoop() }]
        }
        launchLightCheck(force: false)
    }

    /// Re-checks every 30 minutes (the IP of a mobile network changes without a switch).
    private func lightLoop() async {
        var minutes = 0
        var logged = [0, 0, 0]
        var loggedErr: String?
        while !Task.isCancelled {
            // hev carries the tailnet (and, with tailnet DNS for all names, every DNS query): light Direct has no health
            // loop, so a hev thread that ended by itself is restarted here (checked every 5 s).
            for _ in 0..<12 {
                try? await Task.sleep(nanoseconds: 5 * 1_000_000_000)
                if Task.isCancelled || !light { return }
                if hev.died {
                    log.warning("light: hev stopped by itself; restarting it")
                    await lock.run {
                        guard self.light else { return }
                        self.hev.stop()
                        await self.startTailnetRelay()
                    }
                }
            }
            if Task.isCancelled || !light { return }
            minutes += 1
            if minutes % 30 == 0 { launchLightCheck(force: false) }
            // The relay's DNS server (tailnet DNS): what it answered, so "names don't resolve" shows in the log. Names
            // the tailnet's DNS couldn't answer (no netmap yet, its servers unreachable) went to 1.1.1.1 / 8.8.8.8.
            if let st = try? await Bridge.call("status"), let n = (st["dnsQueries"] as? NSNumber)?.intValue {
                let now = [n, (st["dnsPublic"] as? NSNumber)?.intValue ?? 0, (st["dnsFailed"] as? NSNumber)?.intValue ?? 0]
                guard now != logged else { continue }
                let e = st["dnsError"] as? String
                let err = (e != nil && e != loggedErr) ? "; last problem: \(e!)" : ""
                logged = now; loggedErr = e
                log.info("light DNS: \(now[0]) queries, \(now[1]) via 1.1.1.1 / 8.8.8.8, \(now[2]) failed\(err)")
            }
        }
    }

    private func launchLightCheck(force: Bool, delayNs: UInt64 = 0) {
        checkTask?.cancel()
        checkTask = Task { [weak self] in
            if delayNs > 0 { try? await Task.sleep(nanoseconds: delayNs) }
            guard let self, !Task.isCancelled, self.light else { return }
            await self.runLightCheck(force: force)
        }
    }

    /// The phone's own IP (fetched outside the tunnel) and its reputation: only a warning, nothing is blocked.
    private func runLightCheck(force: Bool) async {
        let s = store.settings()
        guard s.recheckOnConnect || force else { return }
        update { $0.checking = true }
        let ip: String
        do {
            ip = try await exitIp(proxy: false)
        } catch {
            if Task.isCancelled || !light { return }
            update { $0.checking = false; $0.exitIp = nil; $0.report = nil; $0.ipWarning = "Couldn't check the IP (\(error.localizedDescription))" }
            return
        }
        if Task.isCancelled || !light { return }
        if ip != status.exitIp { update { $0.exitIp = ip; $0.report = nil } }
        let report = await check(ip, force: force)
        if Task.isCancelled || !light { return }
        var warning: String?
        if report.verdict == .UNKNOWN {
            warning = "No reputation source answered"
        } else if report.verdict.severity >= s.rotateThreshold.severity {
            warning = "IP is \(report.verdict.word)"
            if lightWarnedIp != ip {
                lightWarnedIp = ip
                log.info("IP \(ip) is \(report.verdict.word) (direct, warn only)")
                notify("Your IP \(ip) is \(report.verdict.word). Apps use it directly (chain “\(s.chain.name)”).")
            }
        }
        update { $0.report = report; $0.checking = false; $0.ipWarning = warning }
    }

    // MARK: pause

    private var pauseTask: Task<Void, Never>?
    /// What went wrong while entering the pause (shown with it).
    private var pauseNote: String?

    /// The user paused the proxy (Home, widget, Control Center, Shortcuts) until `until`: no chain, traffic goes
    /// direct with the real IP, the tailnet keeps its routes. The proxy comes back by itself (`pauseTask`, and every
    /// (re)connect checks the stored pause, so an extension restart stays paused until then).
    func pause(until: Int64) async {
        store.setPausedUntil(until)
        store.updateSettings(notify: false) { $0.wasConnected = true }
        retryTask?.cancel(); retryTask = nil; retries = 0
        await lock.run { await enterPause(until, started: nil) }
    }

    /// Ends a pause now and connects.
    func resume() async {
        pauseTask?.cancel(); pauseTask = nil
        store.setPausedUntil(nil)
        store.updateSettings(notify: false) { $0.wasConnected = true }
        log.info("pause ended by the user")
        await connect()
    }

    /// Inside the lock.
    private func enterPause(_ until: Int64, started: ((Error?) -> Void)?) async {
        restartHold = false // a pause goes direct on purpose
        await teardown(keepTun: true)
        await tailnet.useExit("")
        let s = store.settings()
        do {
            if s.tailnet.enabled {
                tailnetOnly = true
                try await applyTailnetOnlySettings()
            } else {
                try await applyNetworkSettings(bypassLan: s.bypassLan, capture: false)
            }
        } catch {
            tailnetOnly = false
            log.warning("pause: \(error.localizedDescription)")
            // The capturing routes are still in place with nothing behind them: route nothing instead.
            do {
                try await applyNetworkSettings(bypassLan: s.bypassLan, capture: false)
                pauseNote = s.tailnet.enabled ? "The tailnet couldn't be kept during the pause" : nil
            } catch {
                log.warning("pause: \(error.localizedDescription)")
                pauseNote = "Couldn't switch the network settings: apps may have no internet until the pause ends"
            }
        }
        status = TunnelStatus(phase: .PAUSED)
        status.trafficBlocked = pauseNote?.hasPrefix("Couldn't") == true
        status.message = pauseNote
        pauseNote = nil
        status.pausedUntil = until
        store.saveStatus(status)
        log.info("paused until \(Date(timeIntervalSince1970: Double(until) / 1000).formatted(date: .omitted, time: .shortened)): traffic goes direct" + (s.tailnet.enabled ? ", tailnet stays" : ""))
        started?(nil)
        if tailnetOnly {
            startPathMonitor()
            await startTailnetRelay()
        }
        pauseTask?.cancel()
        pauseTask = Task { [weak self] in
            // Wall clock, checked at least every 30 s (and by wake()): a sleeping device must not stretch the pause.
            while let left = PauseRecord.remaining(until), !Task.isCancelled {
                try? await Task.sleep(until: .now + .milliseconds(min(left, 30_000)), clock: .continuous)
            }
            guard let self, !Task.isCancelled else { return }
            await self.endPause()
        }
    }

    private func endPause() async {
        // Only forgotten, not cancelled: this may run in it, and a cancelled connect() gives up waiting for an exit node.
        pauseTask = nil
        store.setPausedUntil(nil)
        log.info("pause over: connecting")
        await connect()
        // A pause with the kill switch on restarted the tunnel without includeAllNetworks (the app can't change it
        // from here): say so until the user reconnects from the app.
        if store.settings().killSwitch, !light, (provider.protocolConfiguration as? NETunnelProviderProtocol)?.includeAllNetworks == false {
            log.warning("pause over: kill switch only partly on (includeAllNetworks off until reconnected from the app)")
            notify("The proxy is back. Turn ResProxy off and on once to restore the full kill switch.", title: "Pause over", id: "pause")
        }
    }

    /// Routes and DNS of the tailnet-only tunnel. DNS: only the tailnet's MagicDNS suffix (and short names, through the
    /// search domain) goes to hev's fake-IP DNS; the answer is a fake IP that hev maps back to the name, and the relay
    /// sends it to the node. Every other name stays with the network's DNS.
    private func applyTailnetOnlySettings() async throws {
        let ns = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        ns.mtu = NSNumber(value: Hev.mtu)
        let v4 = NEIPv4Settings(addresses: [Hev.tunV4], subnetMasks: ["255.255.255.255"])
        let v6 = NEIPv6Settings(addresses: [Hev.tunV6], networkPrefixLengths: [128])
        if tailnet.enabled {
            v4.includedRoutes = [NEIPv4Route(destinationAddress: Tailnet.v4Range.0, subnetMask: Tailnet.v4Range.1),
                                 NEIPv4Route(destinationAddress: "198.18.0.0", subnetMask: "255.254.0.0")]
            v6.includedRoutes = [Self.tailnetV6Route]
        } else {
            // Light Direct with the tailnet off: nothing goes into the tunnel (it only checks the IP).
            v4.includedRoutes = []
            v6.includedRoutes = []
        }
        let routes = tailnetRoutes()
        Self.addRoutes(routes, v4, v6)
        ns.ipv4Settings = v4
        ns.ipv6Settings = v6
        let domains = tailnetDnsDomains()
        if let (all, match) = lightDns() {
            // Light Direct with tailnet DNS: the relay's DNS server (Go answers tailnet names and asks the tailnet's
            // nameservers, e.g. NextDNS) for every name, or only for the tailnet's and split-DNS domains.
            let dns = NEDNSSettings(servers: [Self.localDns])
            // [""] = the default resolver for every name: nil only does that when the tunnel has the default route,
            // which the light tunnel doesn't (names went to the network's DNS).
            dns.matchDomains = all ? [""] : domains + match
            log.info("light DNS: " + (all ? "all names" : "tailnet and split-DNS domains (\((domains + match).joined(separator: ", ")))") + " → tailnet nameservers")
            dns.searchDomains = Array(domains.prefix(1))
            ns.dnsSettings = dns
        } else if !domains.isEmpty {
            let dns = NEDNSSettings(servers: [Hev.mapDns])
            dns.matchDomains = domains
            dns.searchDomains = Array(domains.prefix(1))
            ns.dnsSettings = dns
        }
        tailnetDnsKey = tailnetOnlyKey()
        try await provider.setTunnelNetworkSettings(ns)
        capturing = false
        settingsApplied = true
        tunFd = rp_find_tun_fd()
        if tunFd < 0 { throw UserError("Couldn't find the tunnel interface") }
    }

    /// The MagicDNS suffix (search domain too, so `nas` becomes `nas.<suffix>`), plus each device's short name so it
    /// also resolves where search domains aren't applied.
    private func tailnetDnsDomains() -> [String] { tailnet.enabled ? Tailnet.matchDomains(tailnet.info.status) : [] }

    /// Subnet routes other devices advertise, when accepted (the node reports none otherwise), minus the network
    /// this iPhone is on: at home, a subnet router sharing the home network pulled the local network into the tunnel,
    /// and with it the iPhone's link to its Apple Watch (no weather, no Watch apps' internet), AirPlay and other local
    /// UDP the relay drops. Those addresses go straight to the local network instead.
    private func tailnetRoutes() -> [String] {
        guard tailnet.running, store.settings().tailnet.acceptRoutes else { return [] }
        let all = tailnet.info.status?.routes ?? []
        if all.isEmpty { return [] }
        let local = Self.localNetworks()
        let kept = Tailnet.routesOffLocal(all, local: local)
        let note = kept == all ? "" : "\(local.joined(separator: ", ")) | \(all.joined(separator: ", "))"
        if note != localRoutesNote {
            localRoutesNote = note
            if !note.isEmpty {
                log.info("tailnet routes: this iPhone is on \(local.joined(separator: ", ")): those addresses go to the local network, not the tunnel (routed: \(kept.isEmpty ? "none" : kept.joined(separator: ", ")))")
            }
        }
        return kept
    }

    /// The subnets of this iPhone's Wi-Fi / wired interfaces (en*): IPv4, and IPv6 other than link-local.
    static func localNetworks() -> [String] {
        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0, let first = head else { return [] }
        defer { freeifaddrs(head) }
        var out: [String] = []
        let upRunning = UInt32(IFF_UP | IFF_RUNNING)
        for p in sequence(first: first, next: { $0.pointee.ifa_next }) {
            let i = p.pointee
            guard String(cString: i.ifa_name).hasPrefix("en"), i.ifa_flags & upRunning == upRunning,
                  let a = i.ifa_addr, let m = i.ifa_netmask else { continue }
            let family = Int32(a.pointee.sa_family)
            let len = family == AF_INET ? 4 : family == AF_INET6 ? 16 : 0
            if len == 0 { continue }
            let addr: [UInt8] = family == AF_INET
                ? a.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { s in withUnsafeBytes(of: s.pointee.sin_addr) { Array($0) } }
                : a.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { s in withUnsafeBytes(of: s.pointee.sin6_addr) { Array($0) } }
            let mask: [UInt8] = family == AF_INET
                ? m.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { s in withUnsafeBytes(of: s.pointee.sin_addr) { Array($0) } }
                : m.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { s in withUnsafeBytes(of: s.pointee.sin6_addr) { Array($0) } }
            let bits = mask.reduce(0) { $0 + $1.nonzeroBitCount }
            // Point-to-point and link-local addresses aren't a local network.
            if bits == 0 || bits == len * 8 || (len == 16 && addr[0] == 0xfe && addr[1] & 0xc0 == 0x80) { continue }
            var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            addr.withUnsafeBytes { _ = inet_ntop(family, $0.baseAddress, &buf, socklen_t(buf.count)) }
            if let c = Cidr("\(String(cString: buf))/\(bits)"), !out.contains(c.description) { out.append(c.description) }
        }
        return out
    }

    private func tailnetOnlyKey() -> String {
        let d = lightDns().map { "\($0.all)|\($0.match.joined(separator: ","))" } ?? "-"
        return "\(tailnet.enabled)|" + tailnetDnsDomains().joined(separator: ",") + "|" + tailnetRoutes().joined(separator: ",") + "|" + d
    }

    /// The relay's DNS server in the light tunnel (inside 100.64/10, so routed into the tunnel; the address Tailscale
    /// uses for its own).
    static let localDns = "100.100.100.100"

    /// Light Direct with DNS "tailnet": nil otherwise. all = the tailnet has global nameservers (every name goes to
    /// the relay's DNS), else match = its split-DNS domains (other names stay with the network's DNS).
    private func lightDns() -> (all: Bool, match: [String])? {
        guard light else { return nil }
        let s = store.settings()
        guard s.dnsAddresses(s.chain) == [ChainDns.tailnet], let st = tailnet.info.status, st.running else { return nil }
        if !st.dnsServers.isEmpty { return (true, []) }
        return st.dnsDomains.isEmpty ? nil : (false, st.dnsDomains)
    }

    /// Accepted subnet routes into the tunnel: the relay sends their addresses to the tailnet.
    static func addRoutes(_ routes: [String], _ v4: NEIPv4Settings, _ v6: NEIPv6Settings) {
        for c in routes.compactMap(Cidr.init) {
            if c.isV4 {
                v4.includedRoutes = (v4.includedRoutes ?? []) + [NEIPv4Route(destinationAddress: c.address, subnetMask: c.netmask)]
            } else {
                v6.includedRoutes = (v6.includedRoutes ?? []) + [NEIPv6Route(destinationAddress: c.address, networkPrefixLength: NSNumber(value: c.bits))]
            }
        }
    }
    /// The network changed: the routes the tunnel takes may too (`tailnetRoutes` leaves out the one this iPhone is on).
    private func localNetworkChanged() {
        guard tailnet.running, !(tailnet.info.status?.routes ?? []).isEmpty else { return }
        tailnetChanged()
    }

    /// The node started, stopped, or its names or routes changed.
    /// The names the relay refuses while the node is down or restarting (bridge `tailnetNames`, audit A10): the last
    /// known MagicDNS suffix and device names, from the running node or, at start, the last `tailnet.json`. Without
    /// them `nas.tail1234.ts.net` went to the proxy and a bare `nas` to the LAN's DNS meanwhile.
    private var tailnetNamesSent: String?
    private func sendTailnetNames() {
        let cur = tailnet.info.status
        let st = (cur?.peers.isEmpty == false || cur?.magicDnsSuffix.isEmpty == false) ? cur : store.lastTailnet()?.status
        let d = Tailnet.downNames(st)
        guard !d.suffix.isEmpty || !d.names.isEmpty else { return }
        let key = d.suffix + "|" + d.names.joined(separator: ",")
        guard key != tailnetNamesSent else { return }
        tailnetNamesSent = key
        Task {
            do { _ = try await Bridge.call("tailnetNames", ["suffix": d.suffix, "names": d.names]) } catch {
                log.warning("tailnet names: \(error.localizedDescription)")
                tailnetNamesSent = nil
            }
        }
    }

    private func tailnetChanged() {
        sendTailnetNames()
        guard tailnetOnly else {
            // Proxy mode: only LAN bypass keeps private ranges off the tunnel, so accepted routes need new settings.
            guard let applied = routesKey, applied != tailnetRoutes().joined(separator: ",") else { return }
            Task {
                await lock.run {
                    guard !tailnetOnly, let applied = routesKey, applied != tailnetRoutes().joined(separator: ",") else { return }
                    // Same utun and fd: hev keeps running.
                    do { try await applyNetworkSettings(bypassLan: bypassLan) } catch {
                        log.warning("tailnet routes: \(error.localizedDescription)")
                    }
                }
            }
            return
        }
        if !light && !tailnet.enabled, let until = store.pausedUntil() {
            // Paused: still paused, now without the tailnet's routes.
            Task { await lock.run { await enterPause(until, started: nil) } }
            return
        }
        guard tailnetOnlyKey() != tailnetDnsKey else { return }
        Task {
            await lock.run {
                guard tailnetOnly, tailnetOnlyKey() != tailnetDnsKey else { return }
                // Same utun and fd: hev keeps running.
                do { try await applyTailnetOnlySettings() } catch { log.warning("tailnet DNS: \(error.localizedDescription)") }
            }
        }
    }

    /// ResProxy off (from an app or widget of an older build): everything stops, the tailnet included.
    func proxyOff() async {
        retryTask?.cancel(); retryTask = nil; retries = 0
        pauseTask?.cancel(); pauseTask = nil
        store.setPausedUntil(nil)
        store.updateSettings(notify: false) { $0.wasConnected = false }
        await tailnet.useExit("")
        await lock.run { await teardown(keepTun: false) }
        provider.cancelTunnelWithError(nil)
    }

    /// Footprint every second (peak kept), a line every minute, in both modes.
    private func memoryLoop() async {
        var tick = 0
        var highAt = -300
        while !Task.isCancelled {
            try? await Task.sleep(nanoseconds: 1_000_000_000)
            let mb = memoryFootprintMB()
            memoryPeak = max(memoryPeak, mb)
            RunRecord.alive(mb: mb, peak: memoryPeak)
            tick += 1
            // iOS kills the extension at ~50 MB and leaves no report: say what is running while it still can be said.
            if mb >= 40, tick - highAt >= 300 {
                highAt = tick
                let top = (try? await Bridge.call("memTop"))?["top"] as? String
                log.warning("memory high: \(mb) MB; goroutines: \(top ?? "?")")
                await logMemory()
            } else if tick % 60 == 0 { await logMemory() }
        }
    }

    // MARK: status

    func update(_ f: (inout TunnelStatus) -> Void) {
        let before = status
        var next = status
        f(&next)
        // While the connection is down nothing leaves the phone as long as the routes capture it, gate open or not.
        if next.phase == .PROXY_DOWN { next.trafficBlocked = capturing }
        else if before.phase == .PROXY_DOWN && next.phase == .CONNECTED && !light { next.trafficBlocked = !gateOpen }
        status = next
        if status.phase != before.phase || status.message != before.message || status.exitIp != before.exitIp ||
            status.report != before.report || status.trafficBlocked != before.trafficBlocked || status.checking != before.checking {
            store.saveStatus(status)
        }
        if status.phase != before.phase || status.message != before.message {
            log.info("status \(status.phase.rawValue)\(status.trafficBlocked ? " (blocked)" : "")\(status.message.map { ": " + $0 } ?? "")")
        }
        if status.exitIp != before.exitIp, let ip = status.exitIp { log.info("exit IP \(ip)") }
        if status.report != before.report, let r = status.report {
            log.info("reputation \(r.ip): \(r.verdict.rawValue) (\(r.results.count) sources)")
        }
    }

    private func describe(_ e: Error) -> String {
        if let b = e as? BridgeError, b.code == "auth" {
            return "\(profile?.provider.label ?? "Proxy") rejected the proxy username/password (Settings → Providers)"
        }
        return e.localizedDescription
    }

    /// "IPRoyal · Paris, France" (residential) or "IPRoyal · ISP · My proxy".
    private func displayName(_ p: Profile, _ s: AppSettings) -> String {
        p.isStatic ? p.name : "\(p.provider.label) · \(s.location.label)"
    }

    /// Status profile id: the provider, plus the selected proxy for ISP / mobile (the app reloads settings when it
    /// changes, e.g. after the tunnel switched to another ISP proxy).
    private func profileKey(_ p: Profile) -> String {
        p.staticProxy.map { "\(p.provider.rawValue):\($0.id)" } ?? p.provider.rawValue
    }

    // MARK: lifecycle

    private func keys() -> Keys {
        let s = store.settings()
        let cs = s.connection
        let acc = store.account(s.provider)
        var vpn = ""
        if s.chainEnabled {
            switch VpnExit.parse(s.vpnExit) {
            case .imported(let id): vpn = String(store.vpnProfiles().first { $0.id == id }?.config.hashValue ?? 0)
            case .mullvad(let code): vpn = code + "/" + (store.mullvad()?.number ?? "") + "/" + (store.mullvad()?.device?.id ?? "")
            case nil: vpn = ""
            }
        }
        // Only what reaches the upstream: a proxy's new name or expiry (saved accounts) must not rebuild.
        let st = s.selectedProxy(acc).map { [$0.id, $0.host, "\($0.httpPort)", "\($0.socksPort)", $0.username, $0.password].joined(separator: "\u{2}") } ?? ""
        return Keys(
            tun: "\(s.bypassLan)",
            upstream: [s.provider.rawValue, cs.protocol.rawValue, "\(cs.sticky)", "\(cs.lifetimeMinutes)",
                       cs.gateway(s.provider).map { "\($0.host):\($0.port)" } ?? "", acc?.username ?? "", acc?.password ?? "",
                       s.proxyType.rawValue, st,
                       // The residential place: a pushed or edited chain can change only that (the pickers apply it
                       // themselves and store the new keys, so one change is one update).
                       s.chain.hop(.PROXY) != nil && s.proxyType == .RESIDENTIAL ? s.sessionKey : ""].joined(separator: "\u{1}"),
            chain: ["\(s.chainEnabled)", s.vpnExit, vpn, s.activeChain,
                    s.chain.hops.map(\.kind.rawValue).joined(separator: ">"), s.chain.hop(.EXIT)?.exitNode ?? "",
                    s.dnsAddresses(s.chain).joined(separator: ",")].joined(separator: "\u{1}"))
    }

    /// The upstream is (re)built from the settings as they are now. The routes aren't: a routing change made at the same
    /// time stays pending, and `applySettings` reconnects for it.
    private func markBuilt() {
        let now = keys()
        builtWith = Keys(tun: builtWith?.tun ?? now.tun, upstream: now.upstream, chain: now.chain)
    }

    /// Settings saved by the app (debounced, so typing in a field rebuilds once).
    private func settingsChanged() {
        let s = store.settings()
        killSwitch = s.killSwitch
        bypassLan = s.bypassLan
        settingsDebounce?.cancel()
        settingsDebounce = Task { [weak self] in
            try? await Task.sleep(nanoseconds: 1_500_000_000)
            guard let self, !Task.isCancelled else { return }
            await self.applySettings()
        }
    }

    private func applySettings() async {
        let s = store.settings()
        if light {
            // Another chain, a hop, a rule, a chain DNS or the tailnet off: the full tunnel (or another light one).
            if !s.directLight || s.activeChain != status.chainId {
                log.info("settings changed: leaving the light Direct tunnel")
                await connect()
            } else {
                // Automatic ↔ tailnet DNS: other DNS settings, same utun (hev keeps running).
                await lock.run {
                    guard light, tailnetOnlyKey() != tailnetDnsKey else { return }
                    do { try await applyTailnetOnlySettings() } catch { log.warning("light DNS: \(error.localizedDescription)") }
                }
            }
            return
        }
        if status.isActive && s.directLight && !includesAllNetworks {
            log.info("settings changed: the chain now runs as the light Direct tunnel")
            await connect()
            return
        }
        guard let built = builtWith, status.isActive else {
            // Waiting to reconnect after a failure: the change may be what was missing (an account, a VPN login), or turn
            // the kill switch on while traffic goes direct. Now, not when the backoff is over.
            if let t = retryTask, status.phase == .PROXY_DOWN {
                t.cancel(); retryTask = nil; retries = 0
                log.info("settings changed, reconnecting now")
                await connect()
            }
            return
        }
        if upstreamUp { await rules.apply() }
        let check = checkKey(store.settings())
        if check != builtCheck {
            builtCheck = check
            // Warn only ↔ block, the threshold and checks on / off decide whether the current IP's traffic goes
            // through: check again now.
            if built == keys() {
                log.info("IP check settings changed, re-checking")
                launchCheck(force: false)
                return
            }
        }
        let now = keys()
        if now.tun != built.tun {
            log.info("routing settings changed, reapplying")
            await connect()
        } else if now != built {
            log.info("connection settings changed, rebuilding upstream")
            await lock.run { await rebuildChain() }
            launchCheck(force: false)
        }
    }

    /// Rebuilds the whole chain from the settings, traffic blocked until its exit IP is checked. Under the lock.
    private func rebuildChain() async {
        guard running else { return }
        markBuilt()
        handshakeRepairs = 0
        await blockTraffic()
        update { $0.phase = .CONNECTING; $0.exitIp = nil; $0.report = nil; $0.message = "Applying new settings…" }
        if await reloadChain(), await rebuild() { update { $0.phase = .CONNECTED; $0.message = nil } }
    }

    /// New or removed API keys change which sources a report has: re-check the current IP right away.
    private func apiKeysChanged() {
        reportCache.removeAll()
        if light { launchLightCheck(force: true); return }
        if status.phase == .CONNECTED && !status.checking {
            log.info("API keys changed, re-checking reputation")
            launchCheck(force: true)
        }
    }

    /// Connects (or reconnects). `started` is the startTunnel completion: called once the tunnel's network settings
    /// are applied (traffic captured) or with the error that stopped it.
    func connect(started: ((Error?) -> Void)? = nil) async {
        if started != nil && stopped {
            // iOS starts a tunnel it stopped before in the same process.
            stopped = false
            tailnet.bind()
        }
        if let until = store.pausedUntil() {
            // Paused (a retry, an extension restart, on-demand): stay paused until it ends by itself.
            await lock.run { if !stopped { await enterPause(until, started: started) } }
            return
        }
        if store.settings().directLight {
            if !includesAllNetworks { return await connectLight(started: started) }
            log.info("Direct with the tailnet runs light only without the kill switch's includeAllNetworks: full tunnel until the app restarts it")
        }
        await lock.run {
            guard !stopped else { return }
            // Network settings stay applied (same utun) across a reconnect, so nothing leaks meanwhile.
            await teardown(keepTun: true)
            let s0 = store.settings()
            if s0.chain.hop(.PROXY) != nil && s0.connection.sticky && s0.proxyType == .RESIDENTIAL {
                // Remember the session for this provider + location (new one if none), so switching back reuses it.
                store.updateSettings(notify: false) { $0 = $0.withSession($0.sessionId.isEmpty ? Presets.newSessionId() : $0.sessionId) }
            }
            let s = store.settings()
            killSwitch = s.killSwitch
            bypassLan = s.bypassLan
            let chain = s.chain
            if chain.hop(.EXIT) != nil && !s.tailnet.enabled {
                return await failUnbuilt("Turn on the tailnet (Settings → Tailnet) to use an exit node", started)
            }
            var p: Profile?
            if chain.hop(.PROXY) != nil {
                guard let acc = store.account(s.provider), acc.ready(s.proxyType) else {
                    return await failUnbuilt(Self.noAccount(s), started)
                }
                p = Profile(account: acc, settings: s)
            }
            profile = p
            running = true
            tailnetOnly = false
            let hops = chain.hops.map(\.kind.rawValue)
            log.info("connect: chain “\(chain.name)” [\(hops.isEmpty ? "direct" : hops.joined(separator: " → "))]\(p.map { ", " + displayName($0, s) } ?? ""), VPN \(s.chainEnabled ? s.vpnExit : "off"), DNS \(s.dnsAddresses(chain).isEmpty ? "auto" : s.dnsAddresses(chain).joined(separator: ", ")), kill switch \(s.killSwitch ? "on" : "off")\(s.ipLocked ? ", IP kept" : "")\(chain.warnOnly ? ", bad IPs warn only" : "")")
            builtWith = keys()
            builtCheck = checkKey(s)
            status = TunnelStatus(phase: .CONNECTING)
            update {
                $0.profileId = p.map(profileKey) ?? "chain:" + chain.id
                $0.profileName = p.map { displayName($0, s) } ?? chain.name
                $0.sessionId = p?.sessionId
                $0.chainId = chain.id
                $0.hops = hops
            }
            store.updateSettings(notify: false) { $0.wasConnected = true }
            // Capture all traffic before any upstream I/O.
            do {
                try await applyNetworkSettings(bypassLan: s.bypassLan)
            } catch {
                return fail("Couldn't set up the VPN interface: \(error.localizedDescription)", started)
            }
            started?(nil)
            workers = [Task { await self.statsLoop() }, Task { await self.healthLoop() }, Task { await self.exitWatchLoop() }, Task { await self.balanceLoop() }]
            startPathMonitor()
            guard await reloadChain() else { return }
            do {
                try await startUpstream(p)
                log.info("upstream up")
            } catch let e as UserError {
                log.warning("tunnel start failed: \(e.message)")
                if !(await onProxyFailure(e)) { return }
            } catch {
                log.warning("tunnel start failed: \(error.localizedDescription)")
                if !(await onProxyFailure(error)) { return }
            }
            update {
                if $0.phase != .PROXY_DOWN { $0.phase = .CONNECTED; $0.connectedAt = nowMs(); $0.message = nil }
            }
            if status.phase == .CONNECTED { retries = 0 }
        }
        launchCheck(force: false)
    }

    private static func noAccount(_ s: AppSettings) -> String {
        s.proxyType == .RESIDENTIAL ? "Add your \(s.provider.label) account first"
            : "Add your \(s.provider.label) \(s.proxyType.shortLabel) proxies first (Settings → Providers)"
    }

    /// connect() found nothing it could build. On a running tunnel (a retry, the end of a pause) the routes still have to
    /// follow the kill switch: after a pause they let everything out, and "traffic blocked" would be untrue.
    private func failUnbuilt(_ message: String, _ started: ((Error?) -> Void)?) async {
        if started == nil && capturing != blocking {
            do { try await applyNetworkSettings(bypassLan: bypassLan, capture: blocking) } catch {
                log.warning("network settings: \(error.localizedDescription)")
            }
        }
        fail(started != nil || capturing ? message : "\(message) — traffic goes direct", started)
    }

    /// The tunnel stops (the user, iOS): proxy and tailnet node both.
    func disconnect() async {
        stopped = true
        // A deliberate stop is never a crash: the marker goes before anything that could hang until iOS kills us.
        tailnet.stopping()
        retryTask?.cancel(); retryTask = nil; retries = 0
        pauseTask?.cancel(); pauseTask = nil
        restartHold = false
        await lock.run { await teardown(keepTun: false) }
        // A connect that was failing meanwhile may have scheduled another try.
        retryTask?.cancel(); retryTask = nil
        await tailnet.unbind()
    }

    /// `capture: false` keeps the utun but routes nothing into it (no routes, no DNS): traffic goes direct. Only used
    /// with the kill switch off while the tunnel retries.
    private func applyNetworkSettings(bypassLan: Bool, capture: Bool = true) async throws {
        let ns = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        ns.mtu = NSNumber(value: Hev.mtu)
        let v4 = NEIPv4Settings(addresses: [Hev.tunV4], subnetMasks: ["255.255.255.255"])
        let v6 = NEIPv6Settings(addresses: [Hev.tunV6], networkPrefixLengths: [128])
        routesKey = nil
        if !capture {
            v4.includedRoutes = []
            v6.includedRoutes = []
            ns.ipv4Settings = v4
            ns.ipv6Settings = v6
            try await provider.setTunnelNetworkSettings(ns)
            capturing = false
            return
        }
        v4.includedRoutes = [NEIPv4Route.default()]
        v6.includedRoutes = [NEIPv6Route.default()]
        if bypassLan {
            // LAN bypass: private, link-local and multicast ranges stay off the VPN. 198.18.0.0/15 (TUN, hev's fake-IP
            // DNS) and 100.64.0.0/10 (tailnet devices) stay routed; Tailscale's IPv6 range sits inside the excluded
            // fd00::/8, so it is routed explicitly.
            // Subnet routes accepted from the tailnet (e.g. a home LAN) are carved out of the exclusions and routed
            // in, so away from home their addresses reach the tailnet instead of the local network.
            let routes = tailnetRoutes()
            let excluded = Tailnet.excluding(Self.lanV4 + Self.lanV6, routes: routes)
            v4.excludedRoutes = excluded.filter(\.isV4).map { NEIPv4Route(destinationAddress: $0.address, subnetMask: $0.netmask) }
            v6.excludedRoutes = excluded.filter { !$0.isV4 }
                .map { NEIPv6Route(destinationAddress: $0.address, networkPrefixLength: NSNumber(value: $0.bits)) }
            v6.includedRoutes = [NEIPv6Route.default(), Self.tailnetV6Route]
            Self.addRoutes(routes, v4, v6)
            routesKey = routes.joined(separator: ",")
            if !routes.isEmpty { log.info("tailnet routes into the tunnel: \(routes.joined(separator: ", "))") }
        }
        ns.ipv4Settings = v4
        ns.ipv6Settings = v6
        // Fake-IP DNS: apps get 198.19/16 addresses, hev sends the hostname to the proxy. DNS can't leak.
        let dns = NEDNSSettings(servers: [Hev.mapDns])
        dns.matchDomains = [""]
        ns.dnsSettings = dns
        try await provider.setTunnelNetworkSettings(ns)
        capturing = true
        settingsApplied = true
        tunFd = rp_find_tun_fd()
        if tunFd < 0 { throw UserError("Couldn't find the tunnel interface") }
    }

    static let lanV4 = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "224.0.0.0/4", "255.255.255.255/32"]
    static let lanV6 = ["fe80::/10", "fd00::/8", "ff00::/8"]

    static var tailnetV6Route: NEIPv6Route {
        NEIPv6Route(destinationAddress: Tailnet.v6Range.0, networkPrefixLength: NSNumber(value: Tailnet.v6Range.1))
    }

    /// (Re)resolves the VPN to chain through (imported profile or a Mullvad server). Returns false if torn down.
    private func reloadChain() async -> Bool {
        chainConfig = nil
        chainParsed = nil
        let s = store.settings()
        if !s.chainEnabled {
            update { $0.chainName = nil; $0.vpnPingMs = nil }
            return true
        }
        do {
            let (name, cfg) = try await resolveVpn(s)
            chainParsed = try WireGuardConfig.parse(cfg)
            chainConfig = cfg
            chainBroken = false
            update { $0.chainName = name; $0.vpnPingMs = nil }
            let device: String = {
                if case .mullvad = VpnExit.parse(s.vpnExit), let d = store.mullvad()?.device { return ", device \(d.name)" }
                return ""
            }()
            log.info("VPN: \(name)\(device)")
            return true
        } catch {
            log.warning("VPN chain: \(error.localizedDescription)")
            // Never fall back to an unchained connection: that would show the real IP to the proxy.
            update { $0.chainName = nil }
            chainBroken = true
            chainError = "VPN: \(error.localizedDescription)"
            // Nor on the chain that ran before: its probe and IP check would pass and open the gate under the new name.
            await dropChain()
            return await onProxyFailure(UserError(chainError))
        }
    }

    /// Stops the active chain in the relay, which then refuses connections (hev, the relay's port and tailnet connections
    /// stay). For a chain that can't be built: what ran before must not carry traffic in its place.
    private func dropChain() async {
        upstreamUp = false
        relayPort = 0
        gateOpen = false
        _ = try? await Bridge.call("stopChain")
    }

    /// The Mullvad server list: the saved one at once, refreshed in the background every 6 h. Asking first held up every
    /// rebuild for as long as the API took to time out where it's blocked.
    private func mullvadRelays() async throws -> [MullvadRelay] {
        let saved = store.cachedRelays()
        guard !saved.isEmpty else {
            let list = try await mullvadClient.relays()
            store.saveRelays(list)
            relaysAskedAt = Date()
            return list
        }
        if Date().timeIntervalSince(relaysAskedAt) > 6 * 3600 {
            relaysAskedAt = Date()
            Task { [weak self] in
                guard let self else { return }
                do { self.store.saveRelays(try await self.mullvadClient.relays()) } catch {
                    // Again in 5 minutes.
                    self.relaysAskedAt = Date().addingTimeInterval(-6 * 3600 + 300)
                }
            }
        }
        return saved
    }

    private var mullvadClient: MullvadClient { MullvadClient { try await Bridge.fetch($0) } }

    /// The VPN to chain through: a display name and its wg-quick config. Throws with a user-facing message.
    func resolveVpn(_ s: AppSettings) async throws -> (String, String) {
        switch VpnExit.parse(s.vpnExit) {
        case .imported(let id):
            guard let p = store.vpnProfiles().first(where: { $0.id == id }) else { throw UserError("The selected VPN profile was removed") }
            return (p.name, p.config)
        case .mullvad(let code):
            let cur = store.mullvad()
            if let cur, cur.device == nil, cur.signedOut {
                throw UserError("Signed out of Mullvad on this iPhone. Log in again in Settings → VPN.")
            }
            var acc = cur
            if acc?.device == nil {
                guard let c = cur else { throw UserError("Add your Mullvad account number in Settings → VPN") }
                acc = try await mullvadClient.login(c.number, existing: c.device)
                store.saveMullvad(acc)
            }
            let relays = try await mullvadRelays()
            // Same server for this install every time; installs sharing the device land on different ones.
            guard let relay = Mullvad.pickRelay(code, relays, slot: store.vpnSlot()) else { throw UserError("No Mullvad server matches “\(code)”") }
            return ("Mullvad \(relay.city) · \(relay.hostname)", Mullvad.wgQuick(acc!.device!, relay))
        case nil:
            throw UserError("Choose a VPN server on the home screen")
        }
    }

    /// Checks that this install's Mullvad device still exists; a removed one signs this install out (no silent
    /// re-registration, which would take a slot).
    private func verifyMullvadDevice() async {
        guard let acc = store.mullvad(), let d = acc.device else { return }
        guard let ok = try? await mullvadClient.isDeviceRegistered(acc.number, d.id) else { return }
        if !ok {
            var a = acc
            a.device = nil
            a.signedOut = true
            store.saveMullvad(a)
        }
    }

    /// Moves this install to another server of the selected Mullvad location; false when there is no other one (a fixed
    /// server, a one-server location or an imported profile).
    private func nextVpnServer() -> Bool {
        let s = store.settings()
        guard s.chainEnabled, case .mullvad(let code) = VpnExit.parse(s.vpnExit) else { return false }
        let n = Mullvad.candidates(code, store.cachedRelays()).count
        guard n >= 2 else { return false }
        store.shiftVpnSlot(count: n)
        return true
    }

    /// This many handshake renewals within the window (normally one per 2 minutes) means the key is shared.
    private static let keyClashHandshakes = 3
    private static let keyClashWindow: TimeInterval = 130
    private static let keyClashReason = "VPN server was shared with another phone"

    /// New sticky session (and/or new location / selected proxy from settings) while keeping the TUN up. ISP and
    /// mobile proxies have no session: the selected proxy is (re)applied.
    /// `gen`: the `gateGen` an automatic switch was decided at; it's dropped when traffic was blocked since (another
    /// chain, a rebuild), or it would replace that connection's session.
    private func switchSession(_ sessionId: String, gen: Int? = nil) async {
        await lock.run {
            guard profile != nil else { return }
            if let gen, gen != gateGen { return }
            if let built = builtWith, keys().chain != built.chain {
                // The chain changed a moment ago and isn't built yet (settings are debounced). Swapping the proxy on the
                // old chain would run the new one without its VPN or exit node.
                log.info("the chain changed meanwhile: rebuilding it")
                // The same place (only the VPN, or a Mullvad login just now): the new session still applies.
                if keys().upstream == built.upstream {
                    store.updateSettings(notify: false) { if $0.proxyType == .RESIDENTIAL { $0 = $0.withSession(sessionId) } }
                }
                await rebuildChain()
                return
            }
            await blockTraffic()
            let s = store.updateSettings(notify: false) { if $0.proxyType == .RESIDENTIAL { $0 = $0.withSession(sessionId) } }
            guard let acc = store.account(s.provider), acc.ready(s.proxyType) else {
                await dropChain()
                _ = await onProxyFailure(UserError(Self.noAccount(s)))
                return
            }
            let p = Profile(account: acc, settings: s, sessionId: sessionId)
            profile = p
            update {
                $0.phase = .ROTATING; $0.sessionId = p.sessionId; $0.exitIp = nil; $0.report = nil
                $0.profileId = profileKey(p)
                $0.profileName = displayName(p, s)
            }
            markBuilt()
            do {
                if upstreamUp {
                    // Same VPN and listeners; the relay drops connections of the old session.
                    _ = try await Bridge.call("upstream", ["upstream": Bridge.endpointJSON(try endpoint(p))])
                } else {
                    try await startUpstream(p)
                }
                update { $0.phase = .CONNECTED; $0.message = nil }
            } catch {
                // Not on with the old session: the health loop rebuilds.
                await dropChain()
                _ = await onProxyFailure(error)
            }
        }
    }

    /// Re-reads the profile (credentials, gateway, protocol) and restarts the upstream. False if it couldn't.
    /// hev keeps running unless `restartEngine` (see `startUpstream`).
    private func rebuild(restartEngine: Bool = false) async -> Bool {
        var s = store.settings()
        update { $0.chainId = s.chain.id; $0.hops = s.chain.hops.map(\.kind.rawValue) }
        guard s.chain.hop(.PROXY) != nil else {
            profile = nil
            update { $0.profileId = "chain:" + s.chain.id; $0.profileName = s.chain.name; $0.sessionId = nil }
            do {
                try await startUpstream(nil, restartEngine: restartEngine)
                return true
            } catch {
                log.warning("upstream restart failed: \(error.localizedDescription)")
                _ = await onProxyFailure(error)
                return false
            }
        }
        guard let acc = store.account(s.provider), acc.ready(s.proxyType) else {
            log.warning("upstream restart failed: no usable \(s.provider.label) account")
            await dropChain()
            _ = await onProxyFailure(UserError(Self.noAccount(s)))
            return false
        }
        if s.proxyType == .RESIDENTIAL && s.connection.sticky && s.sessionId.isEmpty {
            // E.g. back from ISP / mobile: never run a sticky profile without a session (every connection a new IP).
            s = store.updateSettings(notify: false) { $0 = $0.withSession(Presets.newSessionId()) }
        }
        let p = Profile(account: acc, settings: s)
        profile = p
        update { $0.profileId = profileKey(p); $0.profileName = displayName(p, s) }
        do {
            try await startUpstream(p, restartEngine: restartEngine)
            return true
        } catch {
            log.warning("upstream restart failed: \(error.localizedDescription)")
            _ = await onProxyFailure(error)
            return false
        }
    }

    /// Kill switch on: stay up with traffic blocked and keep retrying (health loop). Off: stop the plumbing, let
    /// traffic go direct and reconnect with backoff. Either way the tunnel stays on. True if the plumbing stays up.
    private func onProxyFailure(_ e: Error) async -> Bool {
        let msg = describe(e)
        if blocking {
            update { $0.phase = .PROXY_DOWN; $0.checking = false; $0.message = "\(msg) — traffic blocked" }
            return true
        }
        // Under the lock and only for the connection that failed: a worker cancelled by a concurrent connect() (or a
        // caller already holding the lock) must not tear down what that connect just built (audit K1).
        let g = connGen
        Task { [weak self] in
            guard let self else { return }
            await self.lock.run {
                guard self.connGen == g, self.running else { return }
                if self.blocking {
                    // Turned on meanwhile: stay up, blocked.
                    self.update { $0.phase = .PROXY_DOWN; $0.checking = false; $0.message = "\(msg) — traffic blocked" }
                    return
                }
                await self.teardown(keepTun: true)
                do { try await self.applyNetworkSettings(bypassLan: self.bypassLan, capture: false) } catch {
                    log.warning("couldn't release traffic: \(error.localizedDescription)")
                }
                self.fail(self.capturing ? msg : "\(msg) — traffic goes direct (kill switch is off)", nil)
            }
        }
        return false
    }

    private func teardown(keepTun: Bool) async {
        checkTask?.cancel(); checkTask = nil
        workers.forEach { $0.cancel() }; workers = []
        pathMonitor?.cancel(); pathMonitor = nil
        cleanIp = nil; waitingForUser = false; gateOpen = false
        gateGen += 1; connGen += 1
        // The relay's gate too: the next chain in this process must not carry apps' traffic before its IP is checked
        // (audit A2; the iOS bridge also closes it in stop / chain).
        _ = try? await Bridge.call("gate", ["open": false])
        hev.stop()
        _ = try? await Bridge.call("stop")
        upstreamUp = false
        relayPort = 0
        chainConfig = nil; chainParsed = nil; chainBroken = false
        profile = nil
        running = false
        builtWith = nil
        failedRepairs = 0
        hevBase = (0, 0); hevLast = (0, 0)
        tailnetOnly = false
        if light { _ = try? await Bridge.call("localDns", ["on": false]) }
        light = false
        if status.phase != .ERROR { status = TunnelStatus() }
        await rules.stop()
        if !keepTun { store.saveStatus(status); await tailnet.useExit("") }
    }

    /// Before the tunnel is up (`started` given), the error goes to iOS and the tunnel doesn't start. After that the
    /// tunnel stays on: PROXY_DOWN "… — retrying" and a reconnect with backoff (5 s … 2 min, forever). Only the user
    /// (Disconnect, iOS Settings) turns it off.
    private func fail(_ message: String, _ started: ((Error?) -> Void)?) {
        if let started {
            log.warning("failed: \(message) (stopping)")
            status = TunnelStatus(phase: .ERROR, message: message)
            store.saveStatus(status)
            started(NSError(domain: "dev.resproxy", code: 1, userInfo: [NSLocalizedDescriptionKey: message]))
            return
        }
        let repairs = status.repairs
        status = TunnelStatus(phase: .PROXY_DOWN, message: "\(message) — retrying")
        update { $0.trafficBlocked = capturing; $0.repairs = repairs }
        scheduleRetry()
    }

    private func scheduleRetry() {
        retryTask?.cancel()
        let delay = min(120.0, 5.0 * pow(2.0, Double(min(retries, 5))))
        retries += 1
        log.info("reconnecting in \(Int(delay)) s")
        // Its own task: connect() tears down the workers, so it must never run inside one of them.
        retryTask = Task { [weak self] in
            try? await Task.sleep(nanoseconds: UInt64(delay * 1_000_000_000))
            guard let self, !Task.isCancelled else { return }
            self.retryTask = nil
            await self.connect()
        }
    }

    // MARK: plumbing

    func endpoint(_ p: Profile) throws -> Endpoint {
        let e = Presets.build(p)
        if e.host.trimmingCharacters(in: .whitespaces).isEmpty { throw UserError("Proxy host is empty") }
        if e.port <= 0 { throw UserError("The proxy has no port (Settings → Providers)") }
        // ISP / mobile proxies may authorize by IP (no login); residential pools always need one.
        if !p.isStatic && e.username.trimmingCharacters(in: .whitespaces).isEmpty { throw UserError("Username is empty") }
        return e
    }

    /// Relay + upstream (+ WireGuard when chaining) in the Go bridge, then hev on the utun. A running hev is kept
    /// (unless `restartEngine`): the relay's SOCKS front keeps its port and credentials, and only the upstream
    /// behind it is replaced. Restarting hev empties its fake-IP DNS table, and every address apps still have cached
    /// (browsers keep them for about a minute) then points nowhere or at a different site, while our own checks,
    /// which don't go through the TUN, stay green. While the upstream is down, the front refuses connections.
    private var loggedBufferCap = false

    private func startUpstream(_ p: Profile?, restartEngine: Bool = false) async throws {
        if chainBroken { await dropChain(); throw UserError(chainError.isEmpty ? "VPN is not available" : chainError) }
        if restartEngine || hev.died { hev.stop() }
        // The old chain goes first: building the new one can take a while (an exit node) or fail.
        await dropChain()
        // The active chain's hops in order (shared/FORMAT.md → Chains); the bridge never runs a shorter one.
        let chain = store.settings().chain
        var hops: [[String: Any]] = []
        for h in chain.hops {
            switch h.kind {
            case .VPN:
                guard let cfg = chainConfig else { throw UserError("VPN is not available") }
                hops.append(["kind": "VPN", "wg": cfg]); chainStartedAt = Date()
            case .PROXY:
                guard let p else { throw UserError("No proxy account for this chain") }
                hops.append(["kind": "PROXY", "proxy": Bridge.endpointJSON(try endpoint(p))])
            case .EXIT:
                // The node is ours alone and its exit-node pref is the only thing set: nothing in the tailnet changes.
                // Dials go through the node's netstack only while the exit route is up (fail closed, never the OS).
                let name = h.exitNodeName.isEmpty ? "exit node" : h.exitNodeName
                if let why = await tailnet.waitExit(h.exitNode, name: name) { throw UserError(why) }
                hops.append(["kind": "EXIT", "exitNode": h.exitNode])
            }
        }
        // Without an exit node of its own, the active chain leaves the setting to the rule chains (one of them may need one).
        if chain.hop(.EXIT) == nil { await tailnet.useExit(store.settings().rulePlan().exitNode ?? "") }
        var args: [String: Any] = ["hops": hops, "token": randomId(24)]
        let dns = store.settings().dnsAddresses(chain)
        if !dns.isEmpty { args["dns"] = dns }
        _ = try await Bridge.call("chain", args)
        if chainConfig != nil, !loggedBufferCap, let st = try? await Bridge.call("status"), let capped = st["vpnBuffersCapped"] as? Bool {
            loggedBufferCap = true
            if capped { log.info("VPN: TCP buffers capped") } else { log.warning("VPN: TCP buffers not capped (wireguard-go changed?)") }
        }
        // The gate stays closed (the bridge closed it): whoever rebuilds checks the exit IP next, and that opens it.
        // Same credentials: the bridge keeps the running front (same port). New ones only for a new hev.
        if !hev.running { socksUser = randomId(16); socksPass = randomId(24) }
        let socks = try await Bridge.call("socks", ["user": socksUser, "pass": socksPass, "lanDirect": bypassLan])
        guard let port = socks["port"] as? Int else { throw UserError("Relay didn't start") }
        relayPort = port
        upstreamUp = true
        // Rule chains riding the active chain's VPN need its new tunnel; the rest only follow settings changes.
        await rules.apply(force: rules.sharesVpn)
        if hev.running && hev.socksPort == port { return }
        if tunFd < 0 { tunFd = rp_find_tun_fd() }
        guard tunFd >= 0 else { throw UserError("Couldn't find the tunnel interface") }
        if hev.running { log.info("relay port changed, restarting tunnel engine") }
        hev.start(fd: tunFd, socksPort: port, user: socksUser, pass: socksPass)
    }

    /// The packet engine carries apps' traffic: hev runs on the utun, attached to the relay's current port.
    private var engineReady: Bool {
        tunFd >= 0 && hev.running && !hev.died && relayPort > 0 && hev.socksPort == relayPort
    }

    /// Starts hev when the upstream is up but the engine isn't (the utun wasn't found, its thread ended). Under the
    /// lock. False when it still isn't running.
    private func ensureEngine() async -> Bool {
        guard running, upstreamUp, relayPort > 0 else { return false }
        if engineReady { return true }
        hev.stop()
        if tunFd < 0 { tunFd = rp_find_tun_fd() }
        guard tunFd >= 0 else {
            log.warning("tunnel engine: the tunnel interface wasn't found")
            return false
        }
        hev.start(fd: tunFd, socksPort: relayPort, user: socksUser, pass: socksPass)
        // A thread that can't start ends at once.
        try? await Task.sleep(nanoseconds: 300_000_000)
        if engineReady { log.info("tunnel engine started") } else { log.warning("tunnel engine didn't start") }
        return engineReady
    }

    private static let handshakeReason = "VPN handshake lost"
    private static let engineDownMessage = "Tunnel engine didn't start — traffic blocked, retrying"
    /// Shown after one failed periodic probe while a quick second one confirms (S10).
    private static let confirmMessage = "Checking the connection…"

    /// The user's Restart (Home): the whole tunnel again (engine, relay, chain, checks) in this extension. The network
    /// settings stay applied (same utun, traffic captured) and the gate stays closed until the new IP is checked, as
    /// with any reconnect; the VPN is never turned off. The tailnet node keeps running. Its own task: connect() tears
    /// down the workers.
    func restart() {
        log.info("restart: user")
        restartHold = true
        retryTask?.cancel(); retryTask = nil; retries = 0
        // The exit node's path runs through the tailnet node: a node that hangs would survive the restart.
        let node = store.settings().chain.hop(.EXIT) != nil
        Task { [weak self] in
            if node { await self?.tailnet.restart() }
            await self?.connect()
        }
    }

    /// Closes the gate and drops apps' open connections: the exit IP is new or not (yet) known to be clean. Returns
    /// this block's generation (reading `gateGen` after the await could get a later block's).
    @discardableResult
    private func blockTraffic() async -> Int {
        gateOpen = false
        gateGen += 1
        let gen = gateGen
        cleanIp = nil
        waitingForUser = false
        update { $0.ipWarning = nil }
        _ = try? await Bridge.call("gate", ["open": false])
        if status.trafficBlocked != true { log.info("gate closed") }
        update { $0.trafficBlocked = true }
        return gen
    }

    /// `gen`: the `gateGen` the caller's check started from; nil only for callers that decided on the current state.
    private func allowTraffic(_ ip: String?, gen: Int? = nil) async {
        if let gen, gen != gateGen {
            // The session or upstream changed while this check ran (New IP, a rebuild): its verdict is about another IP.
            log.info("check result for \(ip ?? "unchecked IP") ignored: the connection changed meanwhile")
            return
        }
        cleanIp = ip
        waitingForUser = false
        restartHold = false
        gateOpen = true
        _ = try? await Bridge.call("gate", ["open": true])
        if status.trafficBlocked { log.info("gate open for \(ip ?? "unchecked IP")") }
        update { $0.trafficBlocked = false }
    }

    /// Wi-Fi ↔ cellular switches leave proxy and VPN sockets dead; rebuild them on the new network.
    private func startPathMonitor() {
        let m = NWPathMonitor()
        var lost = false
        var lastIfaces: [String] = []
        var pending: Task<Void, Never>?
        m.pathUpdateHandler = { [weak self] path in
            let ifaces = path.availableInterfaces.map(\.name).filter { !$0.hasPrefix("utun") && !$0.hasPrefix("ipsec") }
            Task { @MainActor in
                guard let self else { return }
                if path.status != .satisfied { lost = true; self.online = false; return }
                self.online = true
                // The first update just lists what's there; a different network after one, or after a loss, is a switch.
                let switched = !lastIfaces.isEmpty && (lost || ifaces.first != lastIfaces.first)
                // Connected without a network, and now there is one: try at once instead of waiting for a backoff.
                let arrived = lastIfaces.isEmpty && lost
                self.tailnet.networkChanged(iface: ifaces.first, switched: switched || arrived)
                // Joining or leaving the network a subnet route covers (home Wi-Fi) changes which routes the tunnel
                // takes (`tailnetRoutes`); the interface's address may come a moment after the path, so look again.
                self.localNetworkChanged()
                Task { @MainActor [weak self] in try? await Task.sleep(nanoseconds: 3_000_000_000); self?.localNetworkChanged() }
                if arrived && !self.tailnetOnly {
                    log.info("network is back (\(ifaces.first ?? "?"))")
                    pending?.cancel()
                    pending = Task { try? await Task.sleep(nanoseconds: 2_000_000_000); if !Task.isCancelled { await self.repair("network is back", force: true, probeFirst: true) } }
                }
                if switched {
                    log.info("network switched to \(ifaces.first ?? "?")")
                    if self.tailnetOnly {
                        // Light Direct: the new network has another IP.
                        if self.light { self.launchLightCheck(force: false, delayNs: 3_000_000_000) }
                        lost = false; lastIfaces = ifaces; return
                    }
                    pending?.cancel()
                    pending = Task { try? await Task.sleep(nanoseconds: 2_000_000_000); if !Task.isCancelled { await self.repair("network changed", force: true) } }
                }
                lost = false
                lastIfaces = ifaces
            }
        }
        m.start(queue: .main)
        pathMonitor = m
    }

    /// Device woke up: sockets may be stale.
    func wake() {
        if status.phase == .PAUSED {
            if store.pausedUntil() == nil, let t = pauseTask { t.cancel(); Task { await self.endPause() } }
            return
        }
        guard status.isActive, !light else { return }
        Task { await self.repair("device woke up", force: false, probeFirst: true) }
    }

    /// Rebuilds VPN chain, relay and tunnel engine while keeping the TUN up. Rate-limited unless `force`; after
    /// repeated repairs that didn't help, reconnects from scratch.
    private func repair(_ reason: String, force: Bool = false, probeFirst: Bool = false) async {
        guard status.isActive, !light else { return }
        if probeFirst, upstreamUp, (try? await Bridge.call("probe")) != nil { return }
        let now = Date()
        if !force && now.timeIntervalSince(lastRepairAt) < 60 { return }
        lastRepairAt = now
        log.info("repairing connection: \(reason)")
        let retry = reason == "retrying"
        if !retry && failedRepairs >= 3 {
            failedRepairs = 0
            // Not inline: connect()'s teardown cancels the worker (health loop) this repair may be running in.
            Task { [weak self] in
                guard let self else { return }
                await self.connect()
                self.update { if $0.phase == .CONNECTED { $0.repairs += 1; $0.message = "Reconnected (\(reason))" } }
            }
            return
        }
        if !retry { failedRepairs += 1 }
        // A check still running against the upstream we're about to replace would report its aborted probe as
        // "proxy down"; the repair starts a fresh one.
        checkTask?.cancel()
        let mullvad: Bool = { if case .mullvad = VpnExit.parse(store.settings().vpnExit) { return true }; return false }()
        let g = connGen
        await lock.run {
            // A reconnect meanwhile: this repair was for a connection that's gone.
            guard running, connGen == g else { return }
            // The rebuilt chain may come out at another IP: apps wait for its check.
            await blockTraffic()
            if chainConfig != nil && mullvad && reason.hasPrefix("VPN") { await verifyMullvadDevice() }
            if reason == Self.handshakeReason && online {
                // The same server is chosen every time: one that's gone would be tried forever.
                handshakeRepairs += 1
                if handshakeRepairs > 2, nextVpnServer() {
                    handshakeRepairs = 0
                    log.info("VPN: this server doesn't answer, switching to another one of the location")
                }
            }
            chainBroken = false
            markBuilt()
            guard await reloadChain() else { return }
            if await rebuild(restartEngine: reason.hasPrefix(Self.engineReason)) {
                let ready = engineReady ? true : await ensureEngine()
                guard ready else {
                    update { $0.phase = .PROXY_DOWN; $0.message = Self.engineDownMessage }
                    return
                }
                update {
                    $0.phase = .CONNECTED
                    if retry { $0.message = nil } else { $0.repairs += 1; $0.message = "Connection repaired (\(reason))" }
                }
            }
        }
        launchCheck(force: false)
        rules.lookSoon()
    }

    // MARK: background work

    /// Monotonic (down, up) counters; hev's reset on restart, so deltas are tracked across restarts.
    private var hevBase: (Int64, Int64) = (0, 0)
    private var hevLast: (Int64, Int64) = (0, 0)
    private func counters() -> (Int64, Int64) {
        guard hev.running else { return hevLast }
        let raw = hev.stats()
        if raw.down + hevBase.0 < hevLast.0 || raw.up + hevBase.1 < hevLast.1 { hevBase = hevLast }
        hevLast = (raw.down + hevBase.0, raw.up + hevBase.1)
        return hevLast
    }

    /// Bytes relayed so far that aren't the active chain's (down, up): tailnet connections, and DIRECT / rule-chain
    /// traffic of site rules.
    private func tailnetBytes() async -> (Int64, Int64) {
        guard let st = try? await Bridge.call("status") else { return (0, 0) }
        func n(_ k: String) -> Int64 { Int64(st[k] as? Int ?? 0) }
        return (n("tailnetDown") + n("rulesDown"), n("tailnetUp") + n("rulesUp"))
    }

    /// Usage goes to the current proxy hop's provider (it follows chain switches while connected); a chain without a
    /// proxy isn't provider traffic.
    private func statsLoop() async {
        var last: (Int64, Int64) = (0, 0)
        var lastTs: (Int64, Int64)?
        var saved: (Int64, Int64) = (0, 0)
        var tick = 0
        while !Task.isCancelled {
            try? await Task.sleep(nanoseconds: 1_000_000_000)
            if Task.isCancelled { break }
            let (down, up) = counters()
            // hev counts tailnet connections too; they aren't proxy usage (the relay counts them apart).
            let ts = await tailnetBytes()
            let tsDown = lastTs.map { max(0, ts.0 - $0.0) } ?? 0, tsUp = lastTs.map { max(0, ts.1 - $0.1) } ?? 0
            lastTs = ts
            let dDown = max(0, down - last.0 - tsDown), dUp = max(0, up - last.1 - tsUp)
            last = (down, up)
            update { $0.downBps = dDown; $0.upBps = dUp; $0.sessionDown += dDown; $0.sessionUp += dUp }
            tick += 1
            if tick % 10 == 0 {
                if let key = profile?.provider.rawValue { store.addUsage(key, down: status.sessionDown - saved.0, up: status.sessionUp - saved.1) }
                saved = (status.sessionDown, status.sessionUp)
                store.saveStatus(status)
            }
        }
        if let key = profile?.provider.rawValue { store.addUsage(key, down: status.sessionDown - saved.0, up: status.sessionUp - saved.1) }
    }

    /// About every 30 min: providers' balances (traffic / time / money left) into the App Group, and low-balance alerts
    /// (once per crossing; the app shares the record). The app also refreshes them when opened.
    private func balanceLoop() async {
        try? await Task.sleep(nanoseconds: 60_000_000_000)
        while !Task.isCancelled {
            await refreshBalances()
            try? await Task.sleep(nanoseconds: UInt64(Providers.balanceMaxAgeMs) * 1_000_000)
        }
    }

    private func refreshBalances() async {
        let client = ProviderClient { try await Bridge.fetch($0) }
        let saved = store.balances()
        for a in store.accounts() where a.hasBalanceApi {
            if Task.isCancelled { return }
            // Fetched recently (by the app): don't ask again.
            if let b = saved[a.provider.rawValue], b.errors.isEmpty, nowMs() - b.fetchedAt < Providers.balanceMaxAgeMs - 120_000 { continue }
            if let b = await client.balance(a) {
                store.saveBalance(b)
                if !b.errors.isEmpty { log.info("balance \(a.provider.label): \(b.errors.joined(separator: "; "))") }
            }
        }
        for alert in store.takeBalanceAlerts() {
            log.info("balance alert: \(alert.title)")
            notify(alert.body, title: alert.title, id: "balance-\(alert.key)")
        }
    }

    /// Every few seconds: are apps' connections through the relay getting answers, is the VPN handshake fresh,
    /// latencies. Every `healthIntervalSec`: an end-to-end probe. When the proxy answers our probe but app traffic or
    /// the VPN is broken, rebuilds the plumbing.
    private func healthLoop() async {
        var fails = 0
        var deadExitProbes = 0
        var lastProbe = Date()
        var lastPing = Date.distantPast
        var lastExitPing = Date.distantPast
        var seenOk = 0, seenFail = 0
        var flows = FlowOutcomes()
        var failingSince: Date?
        var failsInStreak = 0
        var engine = EngineWatch()
        var engineDeadLogged = false
        var staleSeen = 0
        var staleLoggedAt = Date.distantPast
        var lastHandshakeAt = 0
        var hsChainStart = Date.distantPast
        var recentHandshakes: [Date] = []
        var keyClashWarned = false
        var handshakes = 0
        var summaryAt = Date()
        while !Task.isCancelled {
            try? await Task.sleep(nanoseconds: 5_000_000_000)
            if Task.isCancelled { return }
            let now = Date()
            let interval = TimeInterval(clamp(store.settings().healthIntervalSec, 10, 600))
            let down = status.phase == .PROXY_DOWN
            var suspect: String?

            let st = upstreamUp ? ((try? await Bridge.call("status")) ?? [:]) : [:]
            // 1. Real traffic: only failures and no successes for 20 s means apps have no internet. A success is a
            //    connection that got a reply (`answered`), not a dial the proxy accepted (`conns`): proxies accept
            //    CONNECTs to sites that never answer (stability review S2). Failures: dials that failed, and
            //    connections that sent data and got nothing back within 20 s (`unanswered`).
            let ok = st["conns"] as? Int ?? seenOk, failed = st["connFails"] as? Int ?? seenFail
            let newFail = failed >= seenFail ? failed - seenFail : failed // the bridge restarts its counters with each upstream start
            seenOk = ok; seenFail = failed
            let outcome = flows.delta(answered: st["answered"] as? Int, unanswered: st["unanswered"] as? Int)
            if outcome.answered > 0 {
                failingSince = nil; failsInStreak = 0; failedRepairs = 0
            } else if newFail + outcome.unanswered > 0 {
                if failingSince == nil { failingSince = now }
                failsInStreak += newFail + outcome.unanswered
            }
            if !gateOpen { failingSince = nil; failsInStreak = 0 }
            if let since = failingSince, now.timeIntervalSince(since) > 20, failsInStreak >= 3, (st["failedHosts"] as? Int ?? 0) >= 2 {
                suspect = "apps' connections were failing"
                log.info("relay: \(failsInStreak) failures, no successes; last: \(st["lastError"] as? String ?? "")")
            }

            // 2. Tunnel engine: its thread must be alive, and apps' packets must turn into relay connections. With no
            //    relay connection open or opened for 30 s, everything apps send is new connections that never arrive.
            if hev.died {
                if !engineDeadLogged { log.warning("tunnel engine stopped by itself") }
                engineDeadLogged = true
                suspect = "\(Self.engineReason) stopped"
            } else if hev.running, let accepted = st["socksAccepted"] as? Int {
                engineDeadLogged = false
                // An open but idle connection is no sign of life (it hid an engine that stopped passing new
                // connections, S6): only new relay connections or bytes moving through the relay are.
                let relayBytes = ["up", "down", "tailnetUp", "tailnetDown", "rulesUp", "rulesDown"]
                    .reduce(Int64(0)) { $0 + Int64(st[$1] as? Int ?? 0) }
                // hevLast.1: apps' upload, packets hev read from the TUN.
                if let sent = engine.observe(now: now, accepted: accepted, relayBytes: relayBytes, appUp: hevLast.1, gateOpen: gateOpen) {
                    log.info("tunnel engine: apps sent \(sent) B with no new relay connection or relay traffic")
                    suspect = "\(Self.engineReason) stalled"
                }
            } else {
                engine.reset()
            }
            if let stale = st["staleFakeIps"] as? Int, stale < staleSeen { staleSeen = stale } // new front, new count
            if let stale = st["staleFakeIps"] as? Int, stale > staleSeen, now.timeIntervalSince(staleLoggedAt) > 60 {
                log.info("relay: \(stale - staleSeen) connection(s) to fake IPs the tunnel engine no longer knows")
                staleSeen = stale; staleLoggedAt = now
            }

            // 3. VPN: WireGuard re-handshakes every 2 minutes; an old handshake means the VPN path is dead.
            if let chain = chainParsed, upstreamUp {
                // WireGuard renews its handshake every 2 minutes. Much more often means another tunnel with the same key
                // (a Mullvad device shared with another phone) is on this server: the server talks to one of them at a
                // time, so both keep losing their connections.
                if chainStartedAt != hsChainStart { hsChainStart = chainStartedAt; lastHandshakeAt = 0; recentHandshakes = [] }
                if let at = st["handshakeAt"] as? Int, at > 0, at != lastHandshakeAt {
                    if lastHandshakeAt != 0 { handshakes += 1; recentHandshakes.append(now) }
                    lastHandshakeAt = at
                }
                recentHandshakes.removeAll { now.timeIntervalSince($0) > Self.keyClashWindow }
                if recentHandshakes.count >= Self.keyClashHandshakes {
                    let secs = Int(now.timeIntervalSince(recentHandshakes[0]))
                    recentHandshakes = []
                    if nextVpnServer() {
                        log.info("VPN: \(Self.keyClashHandshakes) handshakes in \(secs) s, the key is in use on this server by another install: switching server")
                        await repair(Self.keyClashReason, force: true)
                        continue
                    } else if !keyClashWarned {
                        keyClashWarned = true
                        log.info("VPN: \(Self.keyClashHandshakes) handshakes in \(secs) s, the key is in use on this server by another install; no other server to switch to")
                        update { $0.message = "Another phone uses this VPN key on the same server, so connections keep dropping. Pick a different VPN server on one of them." }
                    }
                }
                let age = st["handshakeAgeSec"] as? Int
                if (age == nil && now.timeIntervalSince(chainStartedAt) > 20) || (age ?? 0) > 200 { suspect = Self.handshakeReason }
                else if age != nil { handshakeRepairs = 0 }
                if now.timeIntervalSince(lastPing) > 10, let target = chain.pingTarget {
                    lastPing = now
                    if let r = try? await Bridge.call("vpnPing", ["ip": target]), let ms = r["ms"] as? Int { update { $0.vpnPingMs = ms } }
                }
            }
            if let rtt = st["rttMs"] as? Double { update { $0.proxyPingMs = Int(rtt) } }
            if upstreamUp, store.settings().chain.hop(.EXIT) != nil, now.timeIntervalSince(lastExitPing) > 10 {
                lastExitPing = now
                let ms = (try? await Bridge.call("tailnetPingExit"))?["ms"] as? Int
                update { $0.exitPingMs = ms }
            }
            if now.timeIntervalSince(summaryAt) > 15 * 60 {
                summaryAt = now
                log.info("health: relay ok \(ok) failed \(failed), open \(st["socksOpen"] as? Int ?? 0)" + (chainParsed != nil ? "; VPN handshakes \(handshakes)" : ""))
                handshakes = 0
            }

            // Blocked and no check running (it failed, or the proxy dropped mid-check): check again.
            if !gateOpen && !waitingForUser && checkTask == nil && upstreamUp && status.phase == .CONNECTED &&
                now.timeIntervalSince(lastCheckKick) > 30 {
                launchCheck(force: false)
            }

            let backoff = min(5.0 * Double(fails + 1), interval)
            if !upstreamUp {
                // Upstream never came up (e.g. no network / VPN down at connect): keep retrying.
                // Whatever the phase says (a mobile "New IP" sets it by itself): nobody else brings it up.
                if !lock.busy && now.timeIntervalSince(lastProbe) >= backoff {
                    lastProbe = now; fails += 1
                    await repair("retrying", force: true)
                }
                continue
            }
            // After one failed probe, confirm quickly (backoff: 10 s) instead of a whole interval later (S10).
            if suspect == nil && now.timeIntervalSince(lastProbe) < (down || fails > 0 ? backoff : interval) { continue }
            lastProbe = now
            let gen = gateGen
            do {
                let r = try await Bridge.call("probe")
                if Task.isCancelled { return }
                guard upstreamUp else { continue } // stopped meanwhile (a rebuild): this answer is the old chain's
                fails = 0; deadExitProbes = 0
                if status.message == Self.confirmMessage { update { $0.message = nil } }
                // The proxy answers, but apps go through hev: without it nothing is "reachable again" (S1). Retried
                // every few seconds (`down`) until it runs.
                if !engineReady && !hev.died {
                    let started = await lock.run { await ensureEngine() }
                    if Task.isCancelled { return }
                    if !started {
                        update { $0.phase = .PROXY_DOWN; $0.message = Self.engineDownMessage }
                        continue
                    }
                }
                if status.phase == .PROXY_DOWN {
                    update { $0.phase = .CONNECTED; $0.message = "Proxy reachable again" }
                    // The exit may have changed during the outage, whatever the gate says.
                    if checkTask == nil { launchCheck(force: false) }
                }
                update { $0.latencyMs = r["ms"] as? Int }
                if let s = suspect {
                    failingSince = nil; failsInStreak = 0
                    // A dead engine leaves apps with nothing at all: don't wait out the repair rate limit.
                    await repair(s, force: hev.died)
                }
            } catch {
                if Task.isCancelled { return }
                guard upstreamUp, gen == gateGen else { continue } // rebuilt meanwhile: the old chain's failure
                fails += 1
                let code = (error as? BridgeError)?.code
                // The proxy logged us in but couldn't reach the probe target: the sticky session's exit node is gone.
                // Repairs and reconnects reuse the same session, so they'd never get past it.
                deadExitProbes = code == "refused" ? deadExitProbes + 1 : 0
                if deadExitProbes >= 2, profile?.sticky == true, !store.settings().ipLocked {
                    log.info("exit node not answering (\(error.localizedDescription)), switching to a new session")
                    deadExitProbes = 0; fails = 0
                    await switchSession(Presets.newSessionId(), gen: gen)
                    update { $0.message = "Exit IP stopped working — switched to a new one" }
                    launchCheck(force: false)
                    continue
                }
                let auth = code == "auth"
                if fails == 1 && !auth && !down && suspect == nil {
                    // One failed probe isn't an outage yet: say so and check again shortly.
                    log.info("probe failed (\(error.localizedDescription)), checking again shortly")
                    update { $0.message = Self.confirmMessage }
                }
                if fails >= 2 || auth || down || suspect != nil {
                    if !(await onProxyFailure(error)) { return }
                    if !auth && (fails % 3 == 0 || suspect != nil) { await repair(suspect ?? "proxy unreachable", force: fails % 3 == 0) }
                }
            }
        }
    }

    /// Every 5 minutes: is the exit IP still the one that was checked? A provider can move a sticky session to another
    /// IP with every probe still passing. Quiet (no "checking"); failures are the health loop's business.
    private func exitWatchLoop() async {
        var watch = ExitWatch()
        var wait: UInt64 = 300
        while !Task.isCancelled {
            try? await Task.sleep(nanoseconds: wait * 1_000_000_000)
            if Task.isCancelled { return }
            wait = 300
            guard status.phase == .CONNECTED, gateOpen, upstreamUp, checkTask == nil, let clean = cleanIp,
                  let p = profile, p.sticky || p.isStatic, store.settings().recheckOnConnect else { watch = ExitWatch(); continue }
            let gen = gateGen
            guard let ip = try? await exitIp() else { continue }
            if Task.isCancelled { return }
            guard gen == gateGen, checkTask == nil else { watch = ExitWatch(); continue }
            switch watch.found(ip, checked: clean) {
            case .confirm: wait = 10
            case .changed:
                log.info("the exit IP changed from \(clean) to \(ip): checking it")
                launchCheck(force: false)
            case .none, .failed: break
            }
        }
    }

    /// Highest footprint since the last memory line (sampled every second).
    private var memoryPeak = 0

    /// Footprint (jetsam's number, ~50 MB limit, with the peak since the last line) and Go's share of it.
    private func logMemory() async {
        var go = ""
        if let m = try? await Bridge.call("mem") {
            let mb = { (k: String) in String(format: "%.1f", Double(m[k] as? Int ?? 0) / 1_048_576) }
            go = ", Go heap \(mb("heapInuse")) of \(mb("heapSys")) MB, stacks \(mb("stackInuse")) MB, sys \(mb("sys")) MB, \(m["goroutines"] as? Int ?? 0) goroutines"
        }
        let peak = memoryPeak
        memoryPeak = 0
        log.info("memory \(memoryFootprintMB()) MB (peak \(peak))\(go)\(tailnet.running ? ", tailnet on" : ""), session ↓\(formatBytes(status.sessionDown)) ↑\(formatBytes(status.sessionUp))")
    }

    // MARK: reputation check + auto-rotate

    /// "New IP" by the user (the app asks twice first when the IP is kept): residential gets a new sticky session, ISP
    /// the account's next ISP proxy, mobile a new IP from its change-IP link (or the next proxy without one).
    func rotate() {
        guard status.isActive, !light else { return }
        guard let p = profile else {
            update { $0.message = "This chain doesn't end in a proxy: its IP can't be changed here" }
            return
        }
        waitingForUser = false
        guard let st = p.staticProxy else {
            Task {
                await switchSession(Presets.newSessionId())
                launchCheck(force: true)
            }
            return
        }
        if st.type == .MOBILE && Providers.rotateRequest(st) != nil {
            // The link call and the modem's wait run in the check task, so a newer check or a repair cancels them.
            launchCheck(force: true, rotateFirst: st)
            return
        }
        Task {
            if await nextStatic(st, skip: []) {
                launchCheck(force: true)
            } else {
                update {
                    $0.message = st.type == .MOBILE ? "This mobile proxy has no change-IP link (Settings → Providers)"
                        : "This is your only \(st.type.shortLabel) proxy — add more in Settings → Providers"
                }
            }
        }
    }

    /// Switches to the next proxy of the same type that isn't in `skip` (wrapping around); false when there is none.
    private func nextStatic(_ cur: StaticProxy, skip: Set<String>, gen: Int? = nil) async -> Bool {
        if let gen, gen != gateGen { return true } // another connection took over: nothing to switch, not "none left"
        let s = store.settings()
        let list = store.account(s.provider)?.proxies(cur.type) ?? []
        guard !list.isEmpty else { return false }
        let i = list.firstIndex { $0.id == cur.id } ?? -1
        let n = list.count
        guard let next = (1...n).map({ list[(i + $0 + n) % n] }).first(where: { $0.id != cur.id && !skip.contains($0.id) }) else { return false }
        log.info("switching to \(cur.type.rawValue) proxy \(next.label)")
        store.updateSettings(notify: false) { $0.proxyId = next.id }
        await switchSession("", gen: gen)
        return true
    }

    /// Asks the modem for a new IP through the proxy's change-IP link (direct, outside the tunnel); traffic stays
    /// blocked until it's checked. Returns an error message, or nil.
    private func requestMobileIp(_ st: StaticProxy) async -> String? {
        await blockTraffic()
        update { $0.phase = .ROTATING; $0.exitIp = nil; $0.report = nil; $0.message = "Asking the modem for a new IP…" }
        guard let req = Providers.rotateRequest(st) else { return "no change-IP link" }
        do {
            let r = try await Bridge.fetch(req)
            if let e = Providers.mobileProxyError(r.body) { throw UserError(e) }
            guard r.ok else { throw UserError("HTTP \(r.status)") }
            log.info("mobile IP change requested")
            return nil
        } catch {
            log.warning("mobile IP change failed: \(error.localizedDescription)")
            return error.localizedDescription
        }
    }

    /// After the link: the modem reconnects to the carrier, give it time before checking. False if cancelled.
    private func waitForModem(_ err: String?) async -> Bool {
        try? await Task.sleep(nanoseconds: Self.mobileRotateWaitNs)
        if Task.isCancelled {
            // A newer check or a repair took over: don't leave "Getting a new IP…" behind.
            update { st in if st.phase == .ROTATING { st.phase = .CONNECTED; st.message = nil } }
            return false
        }
        let msg = err.map { e in "Couldn't change the mobile IP: \(e)" }
        update { st in
            if st.phase == .ROTATING { st.phase = .CONNECTED }
            st.message = msg
        }
        return true
    }

    private static let mobileRotateWaitNs: UInt64 = 15_000_000_000

    func applyLocation() {
        guard status.isActive, !light else { return }
        // ISP / mobile have no location or session: a changed selection arrives as a settings change (rebuild).
        guard store.settings().proxyType == .RESIDENTIAL else { return }
        Task {
            let s = store.settings()
            await switchSession(s.sessionId.isEmpty ? Presets.newSessionId() : s.sessionId)
            launchCheck(force: false)
        }
    }

    func recheck() {
        if light { return launchLightCheck(force: true) }
        guard status.isActive else { return }
        launchCheck(force: true)
    }

    /// Verifies the proxy works, then exit IP + reputation. Apps' traffic stays blocked until an IP passes
    /// (verdict below the rotate threshold). With auto-rotate on, keeps switching sticky sessions until one does.
    /// `rotateFirst`: a mobile proxy whose change-IP link is called (and the modem waited for) before checking.
    private func launchCheck(force: Bool, rotateFirst: StaticProxy? = nil) {
        checkTask?.cancel()
        lastCheckKick = Date()
        checkTask = Task { [weak self] in
            guard let self else { return }
            if let st = rotateFirst {
                let err = await self.requestMobileIp(st)
                guard await self.waitForModem(err) else { return }
            }
            await self.runCheck(force: force)
            if !Task.isCancelled { self.checkTask = nil }
        }
    }

    private func runCheck(force: Bool) async {
        var attempt = 0
        // ISP proxies auto-rotate already tried in this check: each is tried once.
        var tried = Set<String>()
        while !Task.isCancelled {
            guard upstreamUp, running else { return }
            let p = profile
            // Whatever closes the gate after this point (New IP, a rebuild) makes this round's verdict stale.
            var gen = gateGen
            if let st = p?.staticProxy { tried.insert(st.id) }
            update { $0.checking = true; $0.rotationAttempt = attempt }
            let latency: Int
            do {
                latency = try await Bridge.call("probe")["ms"] as? Int ?? 0
            } catch {
                if Task.isCancelled { return }
                update { $0.checking = false }
                // Rebuilt or switched while it ran: that closed the old connection, nothing failed. Whoever did it checks.
                guard gen == gateGen, upstreamUp else { return }
                _ = await onProxyFailure(error)
                return
            }
            if Task.isCancelled { return }
            guard upstreamUp else { update { $0.checking = false }; return }
            update { $0.latencyMs = latency }
            // The proxy answered our probe, which doesn't use the TUN: green only once the engine carries apps' traffic
            // too (S1). The health loop keeps starting it and checks again once it runs.
            if !engineReady {
                let started = await lock.run { await ensureEngine() }
                if Task.isCancelled { return }
                if !started {
                    update { $0.checking = false; $0.phase = .PROXY_DOWN; $0.message = Self.engineDownMessage }
                    return
                }
            }
            update { if $0.phase == .PROXY_DOWN { $0.phase = .CONNECTED; $0.message = nil } }
            let s = store.settings()
            if !s.recheckOnConnect && !force {
                // Checks are turned off: nothing to wait for.
                await allowTraffic(nil, gen: gen)
                update { $0.checking = false }
                return
            }
            // Warn only: the user's choice, and always for a VPN or exit-node exit (nothing here can change its IP).
            let warnOnly = s.chain.warnOnly || p == nil
            // Without a proxy nothing here can change the exit IP: traffic doesn't wait for the check, which only warns
            // (the chain works: the probe went through it).
            if p == nil && !gateOpen {
                await allowTraffic(nil, gen: gen)
                log.info("no proxy in the chain: traffic allowed, checking the IP in the background")
            }
            let report: ReputationReport
            do {
                let ip = try await exitIp()
                if Task.isCancelled { return }
                // Another session or chain meanwhile: this IP was the old one's. Start over with the new one.
                guard gen == gateGen else { continue }
                // New IP, or it changed under us (provider ended the session).
                if ip != cleanIp && p != nil { gen = await blockTraffic() }
                update { $0.exitIp = ip }
                report = await check(ip, force: force)
            } catch {
                if Task.isCancelled { return }
                guard gen == gateGen else { continue }
                if warnOnly {
                    await allowTraffic(nil, gen: gen)
                    update { $0.checking = false; $0.message = nil; $0.ipWarning = "Couldn't check the IP (\(error.localizedDescription))" }
                    return
                }
                // Unknown exit IP: whatever it is now, it wasn't checked (audit A2). The health loop tries again.
                await blockTraffic()
                update { $0.checking = false; $0.message = "Couldn't check the IP (\(error.localizedDescription)) — traffic blocked, retrying" }
                return
            }
            if Task.isCancelled { return }
            guard gen == gateGen else { continue }
            update { $0.report = report; $0.checking = false }
            if report.verdict == .UNKNOWN {
                if warnOnly {
                    await allowTraffic(report.ip, gen: gen)
                    update { $0.message = nil; $0.ipWarning = "No reputation source answered" }
                    return
                }
                // A re-check of the IP in use: its last verdict stands.
                let passed = gateOpen && cleanIp == report.ip
                update { $0.message = passed ? "No reputation source answered; this IP passed its last check" : "No reputation source answered — traffic blocked, retrying" }
                return
            }
            if report.verdict.severity < s.rotateThreshold.severity {
                await allowTraffic(report.ip, gen: gen)
                update { $0.message = nil; $0.ipWarning = nil }
                if attempt > 0 { notify("Found \(report.verdict.word) IP \(report.ip) after \(attempt) rotation(s)") }
                return
            }
            let word = report.verdict.word
            guard let p, !warnOnly else {
                if cleanIp != report.ip {
                    log.info("exit IP \(report.ip) is \(word): traffic allowed (warn only)")
                    notify("Exit IP \(report.ip) is \(word) — traffic is not blocked (warn only)")
                }
                await allowTraffic(report.ip, gen: gen)
                update { $0.message = nil; $0.ipWarning = "IP is \(word)" }
                return
            }
            let decided = await blockTraffic()
            let st = p.staticProxy
            // ISP IPs are often listed as hosting, which counts as suspicious.
            let hint = st?.type == .ISP && report.verdict == .SUSPICIOUS
                ? " ISP IPs are often listed as hosting: to use it anyway, set “Accept an IP only if it is” to Not bad in Settings → IP reputation."
                : ""
            let mobileLink = st.map { $0.type == .MOBILE && Providers.rotateRequest($0) != nil } ?? false
            // What the user can do: New IP needs a session, a change-IP link or another proxy of the type.
            let others = st.map { x in (store.account(s.provider)?.proxies(x.type).count ?? 0) > 1 } ?? true
            let todo = mobileLink || others ? "Tap New IP." : "Add another \(st?.type.shortLabel ?? "") proxy in Settings → Providers."
            if s.ipLocked {
                waitingForUser = true
                log.info("exit IP \(report.ip) is \(word), IP is kept: blocked until the user acts")
                update { $0.message = "IP is \(word) — traffic blocked. This IP is kept (no automatic change). \(todo)\(hint)" }
                return
            }
            let canRotate: Bool
            if let st {
                canRotate = mobileLink || (store.account(s.provider)?.proxies(st.type) ?? []).contains { !tried.contains($0.id) }
            } else {
                canRotate = p.sticky
            }
            if !s.autoRotate || !canRotate {
                waitingForUser = true
                if let st, s.autoRotate, attempt > 0 {
                    update { $0.message = "None of your \(st.type.shortLabel) proxies passed — traffic blocked.\(hint)" }
                } else {
                    update { $0.message = "IP is \(word) — traffic blocked. \(todo)\(hint)" }
                }
                return
            }
            // No limit: keep rotating until an IP passes. After the first quick tries, pace them (20 s).
            if attempt >= 10 {
                if attempt == 10 { notify("No clean IP after \(attempt) tries — traffic blocked, still trying") }
                update { $0.message = "No clean IP after \(attempt) tries — traffic blocked, trying again shortly" }
                try? await Task.sleep(nanoseconds: 20_000_000_000)
                if Task.isCancelled { return }
            }
            attempt += 1
            if let st {
                if mobileLink {
                    let err = await requestMobileIp(st)
                    guard await waitForModem(err) else { return }
                } else if !(await nextStatic(st, skip: tried, gen: decided)) {
                    waitingForUser = true
                    update { $0.message = "None of your \(st.type.shortLabel) proxies passed — traffic blocked.\(hint)" }
                    return
                }
            } else {
                await switchSession(Presets.newSessionId(), gen: decided)
            }
        }
    }

    private func exitIp(proxy: Bool = true) async throws -> String {
        var last: Error = UserError("no answer")
        for url in Reputation.ipEcho {
            if Task.isCancelled { throw CancellationError() }
            do {
                let r = try await Bridge.fetch(HTTPRequest(url: url), proxy: proxy)
                guard r.ok else { throw UserError("HTTP \(r.status)") }
                let ip = Reputation.parseEcho(r.body)
                if !ip.isEmpty { return ip }
            } catch {
                last = error
            }
        }
        throw UserError("Could not determine exit IP: \(last.localizedDescription)")
    }

    func check(_ ip: String, force: Bool) async -> ReputationReport {
        if !force, let c = reportCache.get(ip, now: nowMs()) { return c }
        let keys = store.apiKeys()
        let results = await withTaskGroup(of: SourceResult.self) { group -> [SourceResult] in
            for src in Reputation.sourceRequests(ip: ip, keys: keys) {
                group.addTask { await Self.runSource(src) }
            }
            for (id, zone) in Dnsbl.zones {
                group.addTask {
                    guard let name = Dnsbl.name(ip, zone: zone) else { return .failed(id, "IPv6 not supported") }
                    // The zone's test entry tells "not listed" from a resolver that answers nothing (or everything).
                    async let control = try? Bridge.lookupA(Dnsbl.controlName(zone: zone))
                    let answers = try? await Bridge.lookupA(name)
                    return Dnsbl.interpret(id, answers, control: await control)
                }
            }
            var out: [SourceResult] = []
            for await r in group { out.append(r) }
            return out
        }
        let order = SourceId.allCases
        let sorted = results.sorted { order.firstIndex(of: $0.source)! < order.firstIndex(of: $1.source)! }
        let report = Reputation.aggregate(ip: ip, results: sorted)
        reportCache.put(report)
        return report
    }

    /// Direct first (saves proxy traffic); if that fails (e.g. a filtering DNS sinkholes the API host), via the proxy.
    nonisolated static func runSource(_ src: Reputation.SourceRequest) async -> SourceResult {
        var h = src.headers
        if h["Accept"] == nil { h["Accept"] = "application/json" }
        let req = HTTPRequest(url: src.url, headers: h)
        func body(_ r: HTTPResponse) throws -> String {
            // Error bodies are parsed only when they're JSON (API error objects), not proxy/HTML errors.
            if !r.ok && !r.body.trimmingCharacters(in: .whitespaces).hasPrefix("{") { throw UserError("HTTP \(r.status)") }
            return r.body
        }
        do {
            let text: String
            do { text = try body(try await Bridge.fetch(req)) } catch { text = try body(try await Bridge.fetch(req, proxy: true)) }
            return try src.parse(text)
        } catch {
            return .failed(src.id, error.localizedDescription)
        }
    }

    private func notify(_ text: String, title: String = "IP reputation", id: String = "rotation") {
        let c = UNMutableNotificationContent()
        c.title = title
        c.body = text
        UNUserNotificationCenter.current().add(UNNotificationRequest(identifier: id, content: c, trigger: nil))
    }

    // MARK: app messages

    func handle(_ msg: TunnelMessage) async -> TunnelReply {
        switch msg.cmd {
        case .status: break
        case .rotate: rotate()
        case .applyLocation: applyLocation()
        case .recheck: recheck()
        case .settingsChanged: settingsChanged()
        case .ping: return TunnelReply(status: status, pings: await Bridge.ping(msg.targets ?? []))
        case .tailnetLogout: return TunnelReply(status: status, tailnet: tailnet.info, text: await tailnet.logout())
        case .tailnetLog: return TunnelReply(status: status, tailnet: tailnet.info, text: await tailnet.recentLog())
        case .proxyOff: await proxyOff()
        case .proxyOn: await resume()
        case .pause:
            // Only a running proxy pauses: a pause from off would turn it on when it ends.
            if status.isActive || status.phase == .PAUSED { await pause(until: PauseRecord.until(minutes: msg.minutes ?? 15)) }
        case .resume: await resume()
        case .restart:
            // Only a tunnel that runs (or retries); a paused one stays paused (connect() re-enters the pause).
            if status.isActive || status.phase == .PAUSED { restart() }
        case .speedTest:
            // Light Direct has no chain: apps go out directly, so the test does too (the extension's own sockets).
            guard upstreamUp || light else { return TunnelReply(status: status, text: "Not connected") }
            log.info("speed test through “\(store.settings().chain.name)”" + (light ? " (direct)" : ""))
            var r = SpeedResult()
            do {
                let out = try await Bridge.call("speedTest", light ? ["direct": true] : [:])
                let data = try JSONSerialization.data(withJSONObject: out)
                r = try JSONDecoder().decode(SpeedResult.self, from: data)
            } catch {
                r.error = "The speed test didn't run: \(error.localizedDescription)"
            }
            r.at = nowMs(); r.chainName = store.settings().chain.name
            log.info("speed test: \(r.latencyMs) ms, ↓ \(String(format: "%.1f", r.downMbps)) ↑ \(String(format: "%.1f", r.upMbps)) Mbit/s" + (r.error.map { "; \($0)" } ?? ""))
            return TunnelReply(status: status, speed: r)
        case .exitNodes:
            let (nodes, why) = await tailnet.exitNodes()
            return TunnelReply(status: status, tailnet: tailnet.info, text: why, exitNodes: nodes)
        case .sendChain:
            let why = await tailnet.sendChain(to: msg.peer ?? "", link: msg.text ?? "")
            return TunnelReply(status: status, text: why)
        case .takePushes:
            return TunnelReply(status: status, tailnet: tailnet.info, pushes: await tailnet.takePushes())
        case .pushTargets:
            let (targets, why) = await tailnet.pushTargets()
            return TunnelReply(status: status, text: why, pushTargets: targets)
        case .sendPush:
            return TunnelReply(status: status, text: await tailnet.sendPush(to: msg.peer ?? "", data: msg.text ?? ""))
        }
        return TunnelReply(status: status, tailnet: tailnet.info)
    }
}

/// Physical footprint (what jetsam counts; network extensions are killed at about 50 MB).
func memoryFootprintMB() -> Int {
    var info = task_vm_info_data_t()
    var count = mach_msg_type_number_t(MemoryLayout<task_vm_info_data_t>.size / MemoryLayout<natural_t>.size)
    let kr = withUnsafeMutablePointer(to: &info) {
        $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) { task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), $0, &count) }
    }
    return kr == KERN_SUCCESS ? Int(info.phys_footprint / 1_048_576) : -1
}

/// Why the previous run of the tunnel ended, for diag.log: a Go panic (`go-crash.txt`, written by the runtime through
/// the bridge's crashOutput) or no stop at all (`run.json` still running: killed by iOS, or a panic before crashOutput).
/// Either way iOS keeps no crash report for it, and the tunnel just restarted (on-demand) with nothing in the log.
@MainActor
enum RunRecord {
    private struct Beat: Codable { var started: Int64; var at: Int64; var mb: Int; var peak: Int; var stopped: Bool }
    private static var crashURL: URL { SharedStore.shared.dir.appendingPathComponent("go-crash.txt") }
    private static var runURL: URL { SharedStore.shared.dir.appendingPathComponent("run.json") }
    private static var beat: Beat?
    private static var written = Date.distantPast

    /// The tunnel starts: report how the last run ended, then arm both records.
    static func begin() async {
        let fmt = ISO8601DateFormatter()
        let time = { (ms: Int64) in fmt.string(from: Date(timeIntervalSince1970: Double(ms) / 1000)) }
        if let text = try? String(contentsOf: crashURL, encoding: .utf8), !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            let lines = text.split(separator: "\n", omittingEmptySubsequences: false).prefix(80)
            log.warning("the previous run crashed (Go):\n" + lines.joined(separator: "\n"))
        } else if let d = try? Data(contentsOf: runURL), let r = try? JSONDecoder().decode(Beat.self, from: d), !r.stopped {
            log.warning("the previous run ended without a stop: last seen \(time(r.at)), memory \(r.mb) MB (peak \(r.peak)), running since \(time(r.started))")
        }
        let now = nowMs()
        beat = Beat(started: now, at: now, mb: memoryFootprintMB(), peak: 0, stopped: false)
        save()
        do { _ = try await Bridge.call("crashOutput", ["path": crashURL.path]) } catch {
            log.warning("crash output: \(error.localizedDescription)")
        }
    }

    /// Every second from the memory loop; written every 10 s.
    static func alive(mb: Int, peak: Int) {
        guard beat != nil, Date().timeIntervalSince(written) >= 10 else { return }
        beat?.at = nowMs(); beat?.mb = mb; beat?.peak = peak
        save()
    }

    /// stopTunnel: an ordinary end.
    static func stopped() {
        beat?.stopped = true
        beat?.at = nowMs()
        save()
    }

    private static func save() {
        written = Date()
        if let b = beat, let d = try? JSONEncoder().encode(b) { try? d.write(to: runURL, options: .atomic) }
    }
}
