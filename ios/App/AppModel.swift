// App state: the VPN configuration (NETunnelProviderManager), the tunnel's live status, and the actions the screens
// call. Settings and secrets live in SharedStore (App Group + Keychain), which the tunnel reads too.

import Foundation
import NetworkExtension
import ResProxyCore
import SwiftUI
import UserNotifications

let tunnelBundleId = (Bundle.main.bundleIdentifier ?? "dev.resproxy") + ".tunnel"

/// URLSession-based fetcher for the app's own API calls (Mullvad, location catalogs). While the tunnel is up these go
/// through it like every other app's traffic.
let appFetch: Fetcher = { r in
    guard let url = URL(string: r.url) else { throw UserError("Bad URL") }
    var req = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 25)
    req.httpMethod = r.method
    r.headers.forEach { req.setValue($0.value, forHTTPHeaderField: $0.key) }
    req.httpBody = r.body?.data(using: .utf8)
    let (data, resp) = try await URLSession.shared.data(for: req)
    return HTTPResponse(status: (resp as? HTTPURLResponse)?.statusCode ?? 0, body: String(decoding: data, as: UTF8.self))
}

/// Shows notifications (balance alerts the app itself posts) while the app is in the foreground too; iOS hides them
/// otherwise, and the alert is already recorded as sent.
final class ForegroundNotifications: NSObject, UNUserNotificationCenterDelegate {
    static let shared = ForegroundNotifications()

    func userNotificationCenter(_ center: UNUserNotificationCenter, willPresent notification: UNNotification,
                                withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void) {
        completionHandler([.banner, .list])
    }
}

@MainActor
final class AppModel: ObservableObject {
    let store = SharedStore.shared

    @Published var settings: AppSettings
    @Published var accounts: [Account]
    @Published var apiKeys: ApiKeys
    @Published var vpnProfiles: [VpnProfile]
    /// A link or file opened with the app, shown on the Import page.
    @Published var incoming: IncomingImport?
    @Published var mullvad: MullvadAccount?
    @Published var status = TunnelStatus()
    @Published var vpnState: NEVPNStatus = .invalid
    @Published var error: String?
    @Published var relays: [MullvadRelay]
    @Published var pings: [String: Int] = [:]
    @Published var catalogs: [Provider: LocationCatalog] = [:]
    /// Providers' balances, keyed by provider name (App Group, shared with the tunnel; never in backups).
    @Published var balances: [String: Balance] = [:]
    /// The tailnet node as the tunnel reports it (local state while the tunnel isn't running).
    @Published var tailnet = TailnetInfo()
    /// This iPhone's name in the tailnet once it has joined; nil shows the setup.
    @Published var tailnetJoined: String?
    /// Devices that can be the exit node (from the running tunnel, else the last list) and why the list may be old.
    @Published var exitNodes: [TailnetExitNode] = []
    @Published var exitNodesNote: String?
    /// The last speed test (this run of the app only).
    @Published var speed: SpeedResult?

    private var manager: NETunnelProviderManager?
    private var poller: Task<Void, Never>?
    private var observer: NSObjectProtocol?

    init() {
        UNUserNotificationCenter.current().delegate = ForegroundNotifications.shared
        settings = store.settings()
        accounts = store.accounts()
        apiKeys = store.apiKeys()
        vpnProfiles = store.vpnProfiles()
        mullvad = store.mullvad()
        relays = store.cachedRelays()
        balances = store.balances()
        tailnetJoined = store.tailnetJoined()
        tailnet = TailnetInfo(enabled: settings.tailnet.enabled)
        exitNodes = store.exitNodes()
        for p in [Provider.IPROYAL, .GEONODE] { catalogs[p] = store.cachedCatalog(p) ?? Locations.builtIn() }
        #if DEBUG
        if ProcessInfo.processInfo.environment["RP_DEMO"] != nil { loadDemo(); return }
        // Device tests: RP_TAILNET_CONTROL=http://<mac>:9911 turns the tailnet on with that coordination server
        // (a throwaway tailnet, native/wgbridge/cmd/tailnettest), "tailscale" with Tailscale's, "off" turns it off.
        if let ctl = ProcessInfo.processInfo.environment["RP_TAILNET_CONTROL"] {
            settings = store.updateSettings {
                $0.tailnet.enabled = ctl != "off"
                if ctl != "off" { $0.tailnet.controlUrl = ctl == "tailscale" ? "" : ctl }
            }
        }
        #endif
        Task { await loadManager() }
    }

    #if DEBUG
    /// Simulator screenshots: sample account and a connected, checked status, in memory only (nothing is saved).
    var demo = false
    private func loadDemo() {
        demo = true
        accounts = [Account(provider: .GEONODE, username: "geonode_demo", password: "x")]
        settings.provider = .GEONODE
        settings.location = Location(country: "FR", countryName: "France", city: "paris", cityName: "Paris")
        settings.chainEnabled = true
        settings.vpnExit = VpnExit.mullvad(code: "bg-sof-wg-003").stringValue
        settings.reconcile(before: AppSettings())
        settings.chains[0].name = "Home"
        settings.dnsServers = [DnsServer(name: "Quad9 (DoT)", address: "tls://dns.quad9.net"),
                               DnsServer(name: "Cloudflare (DoH)", address: "https://cloudflare-dns.com/dns-query")]
        settings.chains.append(Chain(name: "Travel", hops: [.vpn(VpnExit.mullvad(code: "se-sto").stringValue)]))
        settings.chains.append(Chain(name: "Proxy only", hops: [.proxy(.GEONODE, location: settings.location)]))
        settings.chains.append(Chain(name: "Via home", hops: [.exit("nH1", name: "nas"), .proxy(.GEONODE, location: settings.location)]))
        settings.rules = [Rule(name: "Banking", match: ["mybank.com", "mybank-cdn.net"], target: Rule.DIRECT),
                          Rule(name: "Trackers", match: ["doubleclick.net", "tracker.example"], target: Rule.BLOCK),
                          Rule(match: ["netflix.com", "nflxvideo.net"], target: settings.chains[1].id),
                          Rule(enabled: false, match: ["10.20.0.0/16"], target: settings.chains[3].id)]
        exitNodes = [TailnetExitNode(id: "nH1", name: "nas"), TailnetExitNode(id: "nL1", name: "laptop", online: false),
                     TailnetExitNode(id: "m1", name: "se-sto-wg-001.mullvad.ts.net", mullvad: true, country: "Sweden", countryCode: "SE", city: "Stockholm"),
                     TailnetExitNode(id: "m2", name: "de-fra-wg-004.mullvad.ts.net", mullvad: true, country: "Germany", countryCode: "DE", city: "Frankfurt")]
        mullvad = MullvadAccount(number: "1234567890123456", expiry: "2027-01-31T00:00:00Z", device: nil, signedOut: false)
        vpnState = .connected
        var st = TunnelStatus(phase: .CONNECTED)
        st.exitIp = "78.242.143.169"; st.trafficBlocked = false; st.chainName = "Mullvad Sofia · bg-sof-wg-003"
        st.downBps = 182_000; st.upBps = 12_400; st.sessionDown = 48_300_000; st.sessionUp = 3_100_000
        st.vpnPingMs = 41; st.proxyPingMs = 118; st.exitPingMs = 23; st.repairs = 1
        st.chainId = settings.chains[0].id; st.hops = ["VPN", "PROXY"]
        st.ruleChains = [{ var r = RuleChainStatus(id: settings.chains[1].id, name: "Travel"); r.open = true; r.exitIp = "185.65.135.12"; r.verdict = .CLEAN; return r }()]
        var geo = SourceResult(source: .IP_API, ok: true)
        geo.country = "France"; geo.countryCode = "FR"; geo.region = "Île-de-France"; geo.city = "Paris"
        geo.isp = "Free SAS"; geo.asn = "AS12322"; geo.connectionType = "residential"
        var pc = SourceResult(source: .PROXYCHECK, ok: true); pc.proxy = true; pc.score = 0
        var bad = SourceResult(source: .IPQS, ok: false); bad.error = "insufficient credits"
        st.report = Reputation.aggregate(ip: "78.242.143.169", results: [geo, pc, bad, SourceResult(source: .DNSBL_SPAMCOP, ok: true)])
        status = st
        // Tailnet: joined and connected, unless the setup screen is being shown.
        if ProcessInfo.processInfo.environment["RP_SCREEN"] != "tailnetsetup" {
            settings.tailnet.enabled = true
            tailnetJoined = "resproxy-iphone"
            var ts = TailnetStatus()
            ts.state = "Running"; ts.ips = ["100.107.33.73", "fd7a:115c:a1e0::6231:214a"]
            ts.dnsName = "resproxy-iphone.tail1234.ts.net"; ts.magicDnsSuffix = "tail1234.ts.net"; ts.routes = ["192.168.1.0/24"]
            ts.keyExpiry = nowMs() + 172 * 86_400_000
            ts.peers = [
                TailnetPeer(hostname: "laptop", dnsName: "laptop.tail1234.ts.net", ips: ["100.64.25.74"], online: true, os: "macOS"),
                TailnetPeer(hostname: "nas", dnsName: "nas.tail1234.ts.net", ips: ["100.72.199.11"], online: true, os: "linux"),
                TailnetPeer(hostname: "pi", dnsName: "pi.tail1234.ts.net", ips: ["100.115.207.50"], online: true, os: "linux", routes: ["192.168.1.0/24"]),
                TailnetPeer(hostname: "old-phone", dnsName: "old-phone.tail1234.ts.net", ips: ["100.110.85.60"], online: false, os: "android"),
                TailnetPeer(hostname: "thinkpad", dnsName: "thinkpad.tail1234.ts.net", ips: ["100.65.96.45"], online: false, os: "windows"),
            ]
            tailnet = TailnetInfo(enabled: true, running: true, status: ts)
        }
    }
    #endif

    /// Any provider set up for any of its proxy types.
    var hasAccount: Bool { accounts.contains { $0.readyAny } }
    func account(_ p: Provider) -> Account { accounts.first { $0.provider == p } ?? Account(provider: p) }

    // MARK: VPN manager

    func loadManager() async {
        let list = (try? await NETunnelProviderManager.loadAllFromPreferences()) ?? []
        manager = list.first { ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == tunnelBundleId } ?? list.first
        if let m = manager {
            vpnState = m.connection.status
            observe(m)
        }
        refreshStatus()
    }

    private func observe(_ m: NETunnelProviderManager) {
        if let o = observer { NotificationCenter.default.removeObserver(o) }
        observer = NotificationCenter.default.addObserver(forName: .NEVPNStatusDidChange, object: m.connection, queue: .main) { [weak self] _ in
            Task { @MainActor in
                guard let self else { return }
                self.vpnState = m.connection.status
                self.refreshStatus()
            }
        }
    }

    /// Creates or updates the VPN configuration from the current settings.
    @discardableResult
    func saveManager(onDemand: Bool? = nil, proxy: Bool = true) async throws -> NETunnelProviderManager {
        let m = manager ?? NETunnelProviderManager()
        let proto = (m.protocolConfiguration as? NETunnelProviderProtocol) ?? NETunnelProviderProtocol()
        proto.providerBundleIdentifier = tunnelBundleId
        proto.serverAddress = "ResProxy"
        // Kill switch: with includeAllNetworks iOS sends nothing outside the tunnel, even while it (re)connects. Not for
        // the tailnet alone (proxy off): everything but the tailnet goes direct there.
        proto.includeAllNetworks = settings.killSwitch && proxy
        proto.excludeLocalNetworks = settings.bypassLan
        proto.disconnectOnSleep = false
        m.protocolConfiguration = proto
        m.localizedDescription = "ResProxy"
        m.isEnabled = true
        let wantOnDemand = onDemand ?? (settings.autoConnect && m.isOnDemandEnabled)
        let rule = NEOnDemandRuleConnect()
        rule.interfaceTypeMatch = .any
        m.onDemandRules = [rule]
        m.isOnDemandEnabled = wantOnDemand
        try await m.saveToPreferences()
        try await m.loadFromPreferences()
        if manager == nil { observe(m) }
        manager = m
        return m
    }

    var isActive: Bool { [.connected, .connecting, .reasserting].contains(vpnState) }

    /// The tailnet switch: on while the setting is on and the tunnel runs (with the VPN off, turning it on starts it).
    var tailnetOn: Bool { settings.tailnet.enabled && isActive }
    /// The proxy (the home power button) is on: the tunnel runs in proxy mode.
    var proxyActive: Bool { isActive && status.phase != .TAILNET_ONLY }
    /// The tunnel runs for the tailnet alone.
    var tailnetOnly: Bool { isActive && status.phase == .TAILNET_ONLY }

    /// Turns the proxy on. In a tailnet-only tunnel: in place, or (kill switch, which lives on the VPN configuration) by
    /// restarting it in proxy mode.
    func connect() async {
        error = nil
        // Only a chain ending in a proxy needs a provider account (a VPN-only chain doesn't).
        guard settings.chain.hop(.PROXY) == nil || account(settings.provider).ready(settings.proxyType) else {
            error = settings.proxyType == .RESIDENTIAL
                ? "Add your \(settings.provider.label) account first (Settings → Providers)"
                : "Add your \(settings.provider.label) \(settings.proxyType.shortLabel) proxies first (Settings → Providers)"
            return
        }
        do {
            if tailnetOnly && !settings.killSwitch {
                _ = await send(TunnelMessage(.proxyOn))
            } else {
                if tailnetOnly { await stopAndWait() }
                let m = try await saveManager(onDemand: settings.autoConnect, proxy: true)
                try m.connection.startVPNTunnel(options: ["mode": "proxy" as NSString])
            }
            UNUserNotificationCenter.current().requestAuthorization(options: [.alert]) { _, _ in }
            startPolling()
        } catch {
            self.error = "Couldn't start the VPN: \(error.localizedDescription)"
        }
    }

    /// Turns the proxy off. With the tailnet on, the tunnel keeps running for it alone.
    func disconnect() async {
        updateSettings { $0.wasConnected = false }
        guard let m = manager else { return }
        if settings.tailnet.enabled && isActive {
            if settings.killSwitch {
                // includeAllNetworks would keep sending everything into a tunnel that routes only the tailnet.
                await stopAndWait()
                await startTailnetOnly()
            } else {
                _ = await send(TunnelMessage(.proxyOff))
            }
            return
        }
        // On-demand would bring it right back.
        if m.isOnDemandEnabled {
            m.isOnDemandEnabled = false
            try? await m.saveToPreferences()
        }
        m.connection.stopVPNTunnel()
    }

    /// Stops the tunnel and waits (up to 5 s) until iOS reports it down, keeping on-demand from restarting it meanwhile.
    private func stopAndWait() async {
        guard let m = manager else { return }
        if m.isOnDemandEnabled {
            m.isOnDemandEnabled = false
            try? await m.saveToPreferences()
        }
        m.connection.stopVPNTunnel()
        for _ in 0..<50 where m.connection.status != .disconnected && m.connection.status != .invalid {
            try? await Task.sleep(nanoseconds: 100_000_000)
        }
    }

    private func startTailnetOnly() async {
        do {
            let m = try await saveManager(onDemand: settings.autoConnect, proxy: false)
            try m.connection.startVPNTunnel(options: ["mode": "tailnet" as NSString])
            startPolling()
        } catch {
            self.error = "Couldn't start the VPN: \(error.localizedDescription)"
        }
    }

    // MARK: tailnet

    /// The tailnet switch. With the proxy off this starts / stops the tunnel; with the proxy on the running tunnel
    /// starts / stops its node and the proxy is untouched.
    func setTailnetEnabled(_ on: Bool) async {
        updateSettings { $0.tailnet.enabled = on }
        tailnet.enabled = on
        if on && !isActive {
            await startTailnetOnly()
        } else if !on && tailnetOnly {
            await stopAndWait()
        }
    }

    /// Joins with an auth key (saved for re-login after expiry) or, with an empty key, by signing in in a browser.
    func joinTailnet(authKey: String) async {
        store.saveTailnetAuthKey(authKey)
        await setTailnetEnabled(true)
    }

    /// Removes this iPhone from the tailnet and forgets it. Returns an error message, or nil.
    func leaveTailnet() async -> String? {
        var err: String?
        if isActive, let r = await send(TunnelMessage(.tailnetLogout)) {
            err = r.text
        } else {
            // No running node: only the local state goes; the device stays listed in the admin console until removed there.
            store.clearTailnet()
        }
        settings = store.settings()
        tailnetJoined = nil
        tailnet = TailnetInfo()
        if tailnetOnly { await stopAndWait() }
        return err
    }

    func tailnetLog() async -> String {
        await send(TunnelMessage(.tailnetLog))?.text ?? ""
    }

    /// Asks the running tunnel's tailnet node for the exit nodes; keeps the last list otherwise.
    func loadExitNodes() async {
        if demo { return }
        if let r = await send(TunnelMessage(.exitNodes)) {
            if let n = r.exitNodes { exitNodes = n; exitNodesNote = nil; return }
            exitNodesNote = (r.text ?? "The tailnet isn't running") + (exitNodes.isEmpty ? "." : ": showing the last list.")
        } else {
            exitNodesNote = settings.tailnet.enabled
                ? "Connect (or turn the tailnet on) to see which exit nodes are online" + (exitNodes.isEmpty ? "." : ": showing the last list.")
                : nil
        }
        exitNodes = store.exitNodes()
    }

    func runSpeedTest() async {
        if demo {
            try? await Task.sleep(nanoseconds: 1_500_000_000)
            var r = SpeedResult(); r.latencyMs = 142; r.downMbps = 38.4; r.upMbps = 11.2; r.downBytes = 25 << 20; r.upBytes = 10 << 20
            r.at = nowMs(); r.chainName = settings.chain.name
            speed = r
            return
        }
        if let r = await send(TunnelMessage(.speedTest)) {
            if let sp = r.speed { speed = sp } else { var e = SpeedResult(); e.error = r.text ?? "Not connected"; speed = e }
        }
    }

    /// Sets (or removes) the active chain's exit node. It always goes first; a VPN can't follow it yet.
    func setExitHop(_ n: TailnetExitNode?) {
        updateActiveChain { c in
            c.hops.removeAll { $0.kind == .EXIT }
            if let n {
                c.hops.removeAll { $0.kind == .VPN }
                c.hops.insert(.exit(n.id, name: n.label), at: 0)
            }
        }
    }

    // MARK: tunnel messages

    func send(_ msg: TunnelMessage) async -> TunnelReply? {
        guard let session = manager?.connection as? NETunnelProviderSession, isActive,
              let data = try? JSONEncoder().encode(msg) else { return nil }
        return await withCheckedContinuation { cont in
            do {
                try session.sendProviderMessage(data) { reply in
                    cont.resume(returning: reply.flatMap { try? JSONDecoder().decode(TunnelReply.self, from: $0) })
                }
            } catch {
                cont.resume(returning: nil)
            }
        }
    }

    #if DEBUG
    private var lastMirror = Date.distantPast
    #endif

    /// Debug builds copy the App Group's log and state into the app's own container, where
    /// `xcrun devicectl device copy from --domain-type appDataContainer` can read them (it can't read the group).
    func mirrorDiagnostics() {
        #if DEBUG
        guard Date().timeIntervalSince(lastMirror) > 3 else { return }
        lastMirror = Date()
        let fm = FileManager.default
        let dst = fm.urls(for: .cachesDirectory, in: .userDomainMask)[0].appendingPathComponent("diag")
        try? fm.createDirectory(at: dst, withIntermediateDirectories: true)
        for name in ["diag.log", "status.json", "settings.json", "tailnet.json"] {
            let to = dst.appendingPathComponent(name)
            try? fm.removeItem(at: to)
            try? fm.copyItem(at: store.dir.appendingPathComponent(name), to: to)
        }
        #endif
    }

    func refreshStatus() {
        #if DEBUG
        if demo { return }
        #endif
        mirrorDiagnostics()
        Task {
            if isActive, let r = await send(TunnelMessage(.status)), let s = r.status {
                // The tunnel switched proxy on its own (ISP auto-rotate, New IP): pick up its settings.
                if s.profileId != status.profileId && status.profileId != nil { settings = store.settings() }
                status = s
                if let t = r.tailnet, t != tailnet { tailnet = t }
                let joined = store.tailnetJoined()
                if joined != tailnetJoined { tailnetJoined = joined }
            } else if !isActive {
                let t = TailnetInfo(enabled: settings.tailnet.enabled, error: store.lastTailnet()?.error)
                if t != tailnet { tailnet = t }
                // Show why it stopped (e.g. an error the tunnel saved), otherwise disconnected.
                let last = store.lastStatus()
                status = last?.phase == .ERROR ? last! : TunnelStatus()
            }
        }
    }

    func startPolling() {
        poller?.cancel()
        poller = Task {
            while !Task.isCancelled {
                refreshStatus()
                try? await Task.sleep(nanoseconds: 1_000_000_000)
            }
        }
    }

    func stopPolling() { poller?.cancel(); poller = nil }

    func rotate() { Task { _ = await send(TunnelMessage(.rotate)); refreshStatus() } }
    func recheck() { Task { _ = await send(TunnelMessage(.recheck)); refreshStatus() } }

    // MARK: settings

    func updateSettings(_ f: (inout AppSettings) -> Void) {
        let before = settings
        #if DEBUG
        if demo { f(&settings); settings.reconcile(before: before); return } // nothing saved
        #endif
        settings = store.updateSettings(f)
        // Kill switch / LAN bypass / auto-connect live on the VPN configuration too. Saving it can restart a running
        // tunnel, so only when one of those changed.
        if manager != nil && (before.killSwitch != settings.killSwitch || before.bypassLan != settings.bypassLan || before.autoConnect != settings.autoConnect) {
            let onDemand = settings.autoConnect && isActive
            let proxy = !tailnetOnly
            Task { try? await saveManager(onDemand: onDemand, proxy: proxy) }
        }
    }

    // MARK: chains

    /// Switches to a saved chain; a running tunnel rebuilds on the settings change.
    func selectChain(_ id: String) {
        guard id != settings.activeChain else { return }
        updateSettings { $0.activeChain = id }
    }

    /// Edits the active chain (hops are re-validated: each kind once, nothing after the proxy).
    func updateActiveChain(_ f: (inout Chain) -> Void) {
        updateSettings { s in
            guard let i = s.chains.firstIndex(where: { $0.id == s.activeChain }) else { return }
            f(&s.chains[i])
            s.chains[i].hops = Chain.valid(s.chains[i].hops)
        }
    }

    /// A copy of `id` (or of the active chain) under a new name, selected.
    func addChain(copying id: String? = nil, name: String? = nil) {
        updateSettings { s in
            let src = s.chains.first { $0.id == (id ?? s.activeChain) } ?? s.chain
            var n = 1
            while s.chains.contains(where: { $0.name == "Chain \(s.chains.count + n)" }) { n += 1 }
            let c = Chain(name: name ?? (id == nil ? "Chain \(s.chains.count + n)" : src.name + " copy"), hops: src.hops, dns: src.dns,
                          badIpAction: src.badIpAction)
            s.chains.append(c)
            s.activeChain = c.id
        }
    }

    func renameChain(_ id: String, _ name: String) {
        let n = name.trimmingCharacters(in: .whitespaces)
        guard !n.isEmpty else { return }
        updateSettings { s in if let i = s.chains.firstIndex(where: { $0.id == id }) { s.chains[i].name = n } }
    }

    /// Never the last one.
    func deleteChain(_ id: String) {
        updateSettings { s in
            guard s.chains.count > 1 else { return }
            s.chains.removeAll { $0.id == id }
            if s.activeChain == id { s.activeChain = s.chains[0].id }
        }
    }

    func setProvider(_ p: Provider) {
        updateSettings { $0 = $0.switchingProvider(to: p) }
        Task { _ = await send(TunnelMessage(.applyLocation)) }
    }

    /// Provider + proxy type from the home proxy picker.
    func setProxy(_ p: Provider, _ t: ProxyType) {
        updateSettings {
            $0 = $0.switchingProvider(to: p)
            $0.proxyType = p.types.contains(t) ? t : p.types[0]
            // Back to residential: this provider + location's remembered session, if still alive.
            if $0.proxyType == .RESIDENTIAL { $0 = $0.restoreSession() }
        }
        Task { _ = await send(TunnelMessage(.applyLocation)) }
        Task { await refreshCatalog(p, force: false) }
    }

    /// Another ISP / mobile proxy; a running tunnel rebuilds on the settings change.
    func selectProxy(_ id: String) {
        updateSettings { $0.proxyId = id }
    }

    func setLocation(_ l: Location) {
        updateSettings {
            $0.location = l
            $0 = $0.restoreSession()
        }
        Task { _ = await send(TunnelMessage(.applyLocation)) }
    }

    func saveAccount(_ a: Account) {
        store.saveAccount(a)
        accounts = store.accounts()
        if !a.hasBalanceApi {
            store.removeBalance(a.provider)
            balances[a.provider.rawValue] = nil
        }
        Task { await refreshCatalog(a.provider, force: false) }
    }

    /// Read-modify-write of the stored account (proxy list edits save right away).
    func updateAccount(_ p: Provider, _ f: (inout Account) -> Void) {
        var a = store.account(p) ?? Account(provider: p)
        f(&a)
        store.saveAccount(a)
        accounts = store.accounts()
    }

    // MARK: providers: balances and proxy lists

    var providerClient: ProviderClient { ProviderClient(fetch: appFetch) }

    /// Fetches balances older than an hour (all with `force`), applies order expiries to the proxies, and notifies
    /// low balances not notified yet (the tunnel does the same about hourly; they share the record).
    func refreshBalances(force: Bool, only: Provider? = nil) async {
        #if DEBUG
        if demo { return }
        #endif
        for a in accounts where a.hasBalanceApi && (only == nil || only == a.provider) {
            if !force, let b = balances[a.provider.rawValue], nowMs() - b.fetchedAt < Providers.balanceMaxAgeMs { continue }
            guard let fetched = await providerClient.balance(a) else { continue }
            let b = store.saveBalance(fetched)
            balances[a.provider.rawValue] = b
            // Order expiries onto the proxies they cover (matched by host).
            if !b.orders.isEmpty, let cur = store.account(a.provider) {
                let applied = Providers.applyOrderExpiries(cur.proxies, b.orders)
                if applied != cur.proxies { updateAccount(a.provider) { $0.proxies = applied } }
            }
        }
        let alerts = store.takeBalanceAlerts()
        guard !alerts.isEmpty else { return }
        let center = UNUserNotificationCenter.current()
        _ = try? await center.requestAuthorization(options: [.alert])
        for a in alerts {
            let c = UNMutableNotificationContent()
            c.title = a.title
            c.body = a.body
            try? await center.add(UNNotificationRequest(identifier: "balance-\(a.key)", content: c, trigger: nil))
        }
    }

    /// Imports the provider's proxy list (mobileproxy.space): entries from its API are updated or replaced, the ones
    /// added by hand stay. Returns how many the provider listed.
    @discardableResult
    func refreshProxies(_ p: Provider) async throws -> Int {
        let a = store.account(p) ?? Account(provider: p)
        let remote = try await providerClient.mobileProxies(a)
        updateAccount(p) { $0.proxies = Providers.mergeRemote($0.proxies, remote: remote, type: .MOBILE) }
        return remote.count
    }

    func saveApiKeys(_ k: ApiKeys) {
        store.saveApiKeys(k)
        apiKeys = k
    }

    func saveVpnProfiles(_ list: [VpnProfile]) {
        store.saveVpnProfiles(list)
        vpnProfiles = list
    }

    // MARK: locations

    func refreshCatalog(_ p: Provider, force: Bool) async {
        guard p.hasLocationApi else { return }
        let acc = account(p)
        guard Locations.canFetch(p, acc) else { return }
        if !force, let c = catalogs[p], c.source != .BUILT_IN, nowMs() - c.fetchedAt < Locations.maxAgeMs { return }
        do {
            let r = try await appFetch(Locations.request(p, acc))
            if r.status == 401 || r.status == 403 { throw UserError(Locations.authError(p, acc)) }
            guard r.ok else { throw UserError("HTTP \(r.status)") }
            let list = try Locations.parse(p, r.body)
            guard !list.isEmpty else { throw UserError("Empty location list") }
            let c = LocationCatalog(countries: list, source: .LIVE, fetchedAt: nowMs())
            catalogs[p] = c
            store.saveCatalog(p, c)
        } catch {
            var c = catalogs[p] ?? Locations.builtIn()
            c.error = error.localizedDescription
            catalogs[p] = c
        }
    }

    // MARK: Mullvad

    var mullvadClient: MullvadClient { MullvadClient(fetch: appFetch) }

    func refreshRelays() async {
        if let r = try? await mullvadClient.relays() {
            relays = r
            store.saveRelays(r)
        }
    }

    func mullvadLogin(_ number: String) async throws {
        let n = Mullvad.normalize(number)
        guard n.count >= 10 else { throw UserError("Enter your 16-digit Mullvad account number") }
        let cur = store.mullvad()
        let acc = try await mullvadClient.login(n, existing: cur?.number == n ? cur?.device : nil)
        store.saveMullvad(acc)
        mullvad = acc
    }

    /// Signs out on this install only: forgets its device key; the device stays on the account for anyone sharing it.
    func mullvadSignOutHere() {
        guard var m = store.mullvad() else { return }
        m.device = nil
        m.signedOut = true
        store.saveMullvad(m)
        mullvad = m
    }

    /// VPN hop values that use this imported profile / the Mullvad account (they go when it goes).
    static func usesProfile(_ id: String) -> (String) -> Bool {
        { v in if case .imported(let x) = VpnExit.parse(v) { return x == id }; return false }
    }
    static let usesMullvad: (String) -> Bool = { v in if case .mullvad = VpnExit.parse(v) { return true }; return false }

    /// Deletes an imported profile and takes it out of every chain (the confirmation said what that does).
    func deleteVpnProfile(_ id: String) {
        updateSettings { $0.removeVpnHops(Self.usesProfile(id)) }
        saveVpnProfiles(vpnProfiles.filter { $0.id != id })
    }

    func mullvadRemoveAccount() {
        updateSettings { $0.removeVpnHops(Self.usesMullvad) }
        store.saveMullvad(nil)
        mullvad = nil
    }

    /// Detects a device removed on mullvad.net or by another install: this install is then signed out.
    func verifyMullvadDevice() async {
        guard let acc = store.mullvad(), let d = acc.device else { return }
        guard let ok = try? await mullvadClient.isDeviceRegistered(acc.number, d.id), !ok else { return }
        mullvadSignOutHere()
    }

    // MARK: backup

    func exportBackup(passphrase: String, shareDevice: Bool) throws -> String {
        try Backup.seal(store.exportPayload(shareMullvadDevice: shareDevice), passphrase: passphrase)
    }

    /// Replaces accounts, settings, API keys and VPN profiles (shared/FORMAT.md import rules).
    func importBackup(_ text: String, passphrase: String) async throws {
        var b = try Backup.open(text, passphrase: passphrase)
        b.migrateLegacyChain()
        store.saveVpnProfiles(b.vpnProfiles)
        // Keep this install's Mullvad device when the number is unchanged; a new number logs in again on connect.
        let n = Mullvad.normalize(b.mullvadNumber)
        let cur = store.mullvad()
        if n.isEmpty { store.saveMullvad(nil) } else if cur?.number != n { store.saveMullvad(MullvadAccount(number: n)) }
        if let d = b.mullvadDevice, !n.isEmpty, !d.privateKey.isEmpty {
            // Uses the shared device; this install's own different device is removed from the account (frees a slot).
            let mine = store.mullvad().flatMap { $0.number == n ? $0 : nil }
            if let old = mine?.device, old.id != d.id { try? await mullvadClient.removeDevice(n, old.id) }
            store.saveMullvad(MullvadAccount(number: n, expiry: mine?.expiry ?? "", device: d))
        }
        store.saveApiKeys(b.apiKeys)
        _ = store.updateSettings { s in
            var x = b.settings
            x.wasConnected = false
            x.sessionId = ""
            // Each device picks its own ISP / mobile IP: keep this one's choice while it names an imported proxy.
            let acc = b.accounts.last(where: { a in a.provider == x.provider })
            if !s.proxyId.isEmpty, acc?.proxies.contains(where: { p in p.type == x.proxyType && p.id == s.proxyId }) == true {
                x.proxyId = s.proxyId
            }
            s = x
        }
        store.saveAccounts(b.accounts)
        reload()
        for a in b.accounts { Task { await refreshCatalog(a.provider, force: true) } }
    }

    func reload() {
        #if DEBUG
        if demo { return }
        #endif
        settings = store.settings()
        accounts = store.accounts()
        apiKeys = store.apiKeys()
        vpnProfiles = store.vpnProfiles()
        mullvad = store.mullvad()
        balances = store.balances()
        tailnetJoined = store.tailnetJoined()
    }

    // MARK: latency (VPN list sorting)

    func measurePings() async {
        var targets = Set<String>()
        for r in relays { targets.insert(r.ipv4) }
        for p in vpnProfiles {
            if let c = try? WireGuardConfig.parse(p.config), let h = c.peers.first?.endpointHost, isIPv4(h) { targets.insert(h) }
        }
        guard !targets.isEmpty else { return }
        // While connected, the app's own pings would go through the tunnel: ask the tunnel (it sits outside).
        if isActive, let r = await send(TunnelMessage(.ping, targets: Array(targets))), let p = r.pings {
            pings = p
        } else if !isActive {
            pings = await Pinger.pingAll(Array(targets))
        }
    }
}
