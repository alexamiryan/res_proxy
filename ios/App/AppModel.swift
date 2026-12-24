// App state: the VPN configuration (NETunnelProviderManager), the tunnel's live status, and the actions the screens
// call. Settings and secrets live in SharedStore (App Group + Keychain), which the tunnel reads too.

import Foundation
import NetworkExtension
import ResProxyCore
import SwiftUI
import UserNotifications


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
    /// Seconds since the tunnel last answered a status poll, once that's too long (stability review S5): Home shows
    /// "Tunnel status unavailable" instead of the last status. nil = fresh.
    @Published var statusAge: Int?
    private var poll = StatusPoll()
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
    /// Config push: "Accept configs" open until (unix ms), pushes waiting for the user (the preview shows the first),
    /// the LAN session's code dialog, the LAN listener's problem, and the last apply / receive message.
    @Published var acceptUntil: Int64?
    @Published var incomingPushes: [IncomingPush] = []
    @Published var lanCode: LanCodePrompt?
    @Published var lanError: String?
    @Published var pushNote: String?
    /// The app is in the foreground (the LAN listener runs only then).
    var foreground = true
    let lanReceiver = LanPushReceiver()
    let bleReceiver = BlePushReceiver()
    /// The open window's QR key (memory only) and the QR code it shows; why Bluetooth isn't advertising.
    var qrWindow: PushQrWindow?
    @Published var pushQr: PushQrLink?
    @Published var bleNote: String?
    /// A pairing QR code scanned or opened as a resproxy://push link: the Push page sends to it.
    @Published var pushLink: PushQrLink?
    /// `pushLink` came from outside the app (onOpenURL: the camera, another app, a web page), not ResProxy's own
    /// scanner: nothing is preselected and sending asks first (audit A1).
    @Published var pushLinkExternal = false
    /// Open the Push page over everything (a resproxy://push link from outside the page).
    @Published var showPushPage = false
    var acceptTimer: Task<Void, Never>?
    var takingPushes = false

    private let vpn = VpnSwitch.shared
    private var manager: NETunnelProviderManager? { vpn.manager }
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
        acceptUntil = store.acceptUntil()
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
        // Settings changed elsewhere (Shortcuts, the widget, Control Center switching chains or the proxy).
        Notify.observe(Notify.settingsChanged) { [weak self] in
            Task { @MainActor in
                guard let self else { return }
                let fresh = self.store.settings()
                if fresh != self.settings { self.settings = fresh }
            }
        }
        Task { await loadManager() }
        setUpPush()
    }

    #if !DEBUG
    /// Demo mode exists only in Debug builds.
    let demo = false
    #endif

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
                TailnetPeer(hostname: "se-sto-wg-001", dnsName: "se-sto-wg-001.mullvad.ts.net", ips: ["100.80.1.1"], online: true, os: "linux", mullvad: true),
                TailnetPeer(hostname: "ch-zrh-wg-002", dnsName: "ch-zrh-wg-002.mullvad.ts.net", ips: ["100.80.1.2"], online: true, os: "linux", mullvad: true),
                TailnetPeer(hostname: "us-nyc-wg-301", dnsName: "us-nyc-wg-301.mullvad.ts.net", ips: ["100.80.1.3"], online: true, os: "linux", mullvad: true),
            ]
            tailnet = TailnetInfo(enabled: true, running: true, status: ts)
        }
        // RP_PUSH=1: "Accept configs" on and a received push in the preview.
        if ProcessInfo.processInfo.environment["RP_PUSH"] != nil {
            acceptUntil = nowMs() + 8 * 60_000
            var b = BackupPayload()
            b.settings = settings
            b.settings.chains.append(Chain(id: "work", name: "Work", hops: [.vpn("wg:missing"), .proxy(.IPROYAL)]))
            b.accounts = [Account(provider: .IPROYAL, username: "u", password: "p")]
            b.apiKeys.abuseIpDb = "k"
            let p = Push.make(b, tailnetAuthKey: "", from: "Pixel 8", parts: [.PROVIDERS, .CHAINS, .REPUTATION, .RULES], full: false)
            incomingPushes = [IncomingPush(payload: p, via: .tailnet, from: "pixel-8", own: true)]
        }
    }
    #endif

    /// Any provider set up for any of its proxy types.
    var hasAccount: Bool { accounts.contains { $0.readyAny } }
    func account(_ p: Provider) -> Account { accounts.first { $0.provider == p } ?? Account(provider: p) }

    // MARK: VPN manager

    func loadManager() async {
        if let m = await vpn.load() {
            vpnState = m.connection.status
            observe(m)
        }
        refreshStatus()
        await vpn.reconcileLight()
    }

    /// See VpnSwitch.reconcileLight (also when the app comes to the front).
    func reconcileLight() async { await vpn.reconcileLight() }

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
        let had = manager
        let m = try await vpn.save(onDemand: onDemand, proxy: proxy)
        if had !== m { observe(m) }
        return m
    }

    var isActive: Bool { [.connected, .connecting, .reasserting].contains(vpnState) }

    /// The tailnet switch: on in the active chain (it runs while ResProxy is on).
    var tailnetOn: Bool { settings.tailnet.enabled }
    /// ResProxy (the home power button) is on and not paused.
    var proxyActive: Bool { isActive && status.phase != .TAILNET_ONLY && status.phase != .PAUSED }
    /// The proxy is paused: traffic goes direct until `status.pausedUntil`.
    var paused: Bool { isActive && status.phase == .PAUSED }
    /// Turns ResProxy on (ends a pause).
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
            let had = manager
            try await vpn.connect()
            if let m = manager, had !== m { observe(m) }
            UNUserNotificationCenter.current().requestAuthorization(options: [.alert]) { _, _ in }
            startPolling()
        } catch {
            self.error = "Couldn't start the VPN: \(error.localizedDescription)"
        }
    }

    /// Proxy off for a while (traffic direct, the tailnet stays), back by itself.
    func pause(minutes: Int) async {
        error = nil
        do {
            try await vpn.pause(minutes: minutes)
            startPolling()
        } catch {
            self.error = "Couldn't pause: \(error.localizedDescription)"
        }
    }

    /// Turns ResProxy off: everything, the tailnet included.
    func disconnect() async {
        #if DEBUG
        if demo { return }
        #endif
        await vpn.disconnect()
        settings = store.settings()
    }


    // MARK: tailnet

    /// The tailnet switch: on or off in the active chain. A running tunnel starts / stops its node.
    func setTailnetEnabled(_ on: Bool) async {
        updateSettings { $0.tailnet.enabled = on }
        tailnet.enabled = settings.tailnet.enabled
    }

    /// Joins with an auth key (saved for re-login after expiry) or, with an empty key, by signing in in a browser. The
    /// node runs in the tunnel, so this turns ResProxy on.
    func joinTailnet(authKey: String) async {
        store.saveTailnetAuthKey(authKey)
        await setTailnetEnabled(true)
        if !isActive { await connect() }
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
        return err
    }

    func tailnetLog() async -> String {
        await send(TunnelMessage(.tailnetLog))?.text ?? ""
    }

    /// Sends a chain link to one of the user's devices through the tunnel's tailnet node; why not, or nil when sent.
    func sendChain(to peer: String, link: String) async -> String? {
        if demo { return nil }
        guard let r = await send(TunnelMessage(.sendChain, peer: peer, text: link)) else {
            return "Turn ResProxy on first: the tailnet runs inside the VPN"
        }
        return r.text
    }

    /// Asks the running tunnel's tailnet node for the exit nodes; keeps the last list otherwise.
    func loadExitNodes() async {
        if demo { return }
        if let r = await send(TunnelMessage(.exitNodes)) {
            if let n = r.exitNodes { exitNodes = n; exitNodesNote = nil; return }
            exitNodesNote = (r.text ?? "The tailnet isn't running") + (exitNodes.isEmpty ? "." : ": showing the last list.")
        } else {
            exitNodesNote = tailnetJoined != nil
                ? "Turn ResProxy on to see which exit nodes are online" + (exitNodes.isEmpty ? "." : ": showing the last list.")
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
        guard isActive else { return nil }
        return await vpn.send(msg)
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
        guard isActive else {
            poll.reset(now: Date())
            if statusAge != nil { statusAge = nil }
            let t = TailnetInfo(enabled: settings.tailnet.enabled, error: store.lastTailnet()?.error)
            if t != tailnet { tailnet = t }
            // Show why it stopped (e.g. an error the tunnel saved), otherwise disconnected.
            let last = store.lastStatus()
            status = last?.phase == .ERROR ? last! : TunnelStatus()
            return
        }
        // While iOS is still starting the extension it may not answer yet: that's no stale status.
        if vpnState == .connecting { poll.markFresh(now: Date()) }
        let age = poll.staleAge(now: Date())
        if age != statusAge { statusAge = age }
        // One poll at a time; a reply counts only for the latest one (a late CONNECTED can't replace a newer state).
        guard let n = poll.begin(now: Date()) else { return }
        Task {
            let r = await vpn.send(TunnelMessage(.status), timeout: poll.timeout)
            guard poll.finish(n, valid: r?.status != nil, now: Date()), isActive, let r, let s = r.status else {
                let age = poll.staleAge(now: Date())
                if age != statusAge { statusAge = age }
                return
            }
            if statusAge != nil { statusAge = nil }
            // The tunnel switched proxy on its own (ISP auto-rotate, New IP): pick up its settings.
            if s.profileId != status.profileId && status.profileId != nil { settings = store.settings() }
            status = s
            if let t = r.tailnet, t != tailnet { tailnet = t }
            if (r.tailnet?.status?.pushes ?? 0) > 0 { Task { await takeTailnetPushes() } }
            let joined = store.tailnetJoined()
            if joined != tailnetJoined { tailnetJoined = joined }
        }
    }

    func startPolling() {
        poller?.cancel()
        poll.reset(now: Date())
        poller = Task {
            while !Task.isCancelled {
                refreshStatus()
                try? await Task.sleep(nanoseconds: 1_000_000_000)
            }
        }
    }

    func stopPolling() { poller?.cancel(); poller = nil; poll.reset(now: Date()) }

    func rotate() { Task { _ = await send(TunnelMessage(.rotate)); refreshStatus() } }
    /// Restarts the whole tunnel inside the extension; traffic stays blocked until the new IP is checked.
    func restartTunnel() {
        #if DEBUG
        if demo {
            status.phase = .CONNECTING; status.trafficBlocked = true
            Task { try? await Task.sleep(nanoseconds: 1_500_000_000); status.phase = .CONNECTED; status.trafficBlocked = false }
            return
        }
        #endif
        Task { _ = await send(TunnelMessage(.restart)); refreshStatus() }
    }
    func recheck() { Task { _ = await send(TunnelMessage(.recheck)); refreshStatus() } }

    // MARK: settings

    func updateSettings(_ f: (inout AppSettings) -> Void) {
        let before = settings
        #if DEBUG
        if demo { f(&settings); settings.reconcile(before: before); return } // nothing saved
        #endif
        settings = store.updateSettings(f)
        if before.directLight != settings.directLight { Task { await vpn.lightChanged(from: before) } }
        // Kill switch / LAN bypass / auto-connect live on the VPN configuration too. Saving it can restart a running
        // tunnel, so only when one of those changed.
        if manager != nil && (before.killSwitch != settings.killSwitch || before.bypassLan != settings.bypassLan || before.autoConnect != settings.autoConnect) {
            let onDemand = settings.autoConnect && isActive
            let proxy = !paused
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
            let c = s.chainCopy(of: id, name: name)
            s.chains.append(c)
            s.activeChain = c.id
        }
    }

    func renameChain(_ id: String, _ name: String) {
        let n = name.trimmingCharacters(in: .whitespaces)
        guard !n.isEmpty else { return }
        updateSettings { s in if let i = s.chains.firstIndex(where: { $0.id == id }) { s.chains[i].name = n } }
    }

    /// Puts the chains in this order (the strip's, the widget's and the backup's). Ids not given keep their place last.
    func orderChains(_ ids: [String]) {
        updateSettings { s in
            let rank = Dictionary(uniqueKeysWithValues: ids.enumerated().map { ($1, $0) })
            s.chains = s.chains.enumerated()
                .sorted { (rank[$0.element.id] ?? ids.count + $0.offset, $0.offset) < (rank[$1.element.id] ?? ids.count + $1.offset, $1.offset) }
                .map(\.element)
        }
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

    /// Fetches balances older than 30 min (all with `force`), applies order expiries to the proxies, and notifies
    /// low balances not notified yet (the tunnel does the same; they share the record).
    func refreshBalances(force: Bool, only: Provider? = nil) async {
        #if DEBUG
        if demo { return }
        #endif
        for a in accounts where a.hasBalanceApi && (only == nil || only == a.provider) {
            if !force, let b = balances[a.provider.rawValue], nowMs() - b.fetchedAt < (b.errors.isEmpty ? Providers.balanceMaxAgeMs : Providers.balanceRetryMs) { continue }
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
        // As the dialog says: the tunnel must not rebuild itself from a half-imported backup.
        if isActive { await disconnect() }
        await importPayload(b) { s, x in
            // Each device picks its own ISP / mobile IP: keep this one's choice while it names an imported proxy.
            let acc = b.accounts.last(where: { a in a.provider == x.provider })
            if !s.proxyId.isEmpty, acc?.proxies.contains(where: { p in p.type == x.proxyType && p.id == s.proxyId }) == true {
                x.proxyId = s.proxyId
            }
        }
    }

    /// The import itself (a backup, or a full config push): `adjust` gets this device's settings and the imported ones.
    func importPayload(_ b: BackupPayload, adjust: (AppSettings, inout AppSettings) -> Void) async {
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
            adjust(s, &x)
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
