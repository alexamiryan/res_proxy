// This install's tailnet node, port of android/.../vpn/TailnetController.kt. It runs inside the packet tunnel while the
// tailnet is turned on, whether the proxy is on or off. Its lifecycle is separate from the proxy's: repairs,
// reconnects, rotations, switching the proxy on or off and the kill switch never touch it, and a tailnet problem never
// fails the tunnel. The node itself is tsnet in the Go bridge (tailnet_ios.go); the relay asks it first for every app
// connection.

import Foundation
import ResProxyCore
import UIKit
import UserNotifications

@MainActor
final class TailnetNode {
    let store = SharedStore.shared
    private let lock = AsyncLock()
    private(set) var info = TailnetInfo()
    /// Called when what the tunnel depends on changed: enabled, running, MagicDNS suffix or device names (DNS settings).
    var onChange: (() -> Void)?

    /// What the node is (re)started from: a change restarts it.
    private struct Spec: Equatable {
        var enabled: Bool; var hostname: String; var controlUrl: String; var authKey: String; var acceptRoutes = true
    }
    private var spec: Spec?
    private var debounce: Task<Void, Never>?
    private var pollTask: Task<Void, Never>?
    private var settleTask: Task<Void, Never>?
    private var crashChecked = false
    private var lastLogged: String?
    private var summaryAt = Date()
    private var loggedFails: Int64 = 0
    /// The watchdog restarted the node for the current run of failed dials: not again until a dial works.
    private var restartedForFails = false
    private var watchdogAt = Date.distantPast
    /// A start that failed (or was held back by the crash guard) is tried again by this task, with backoff: before,
    /// the tailnet stayed "Couldn't start" until it was turned off and on or ResProxy reconnected.
    private var retryTask: Task<Void, Never>?
    private var retryDelay: TimeInterval = 5
    /// The pending retry waits out a crash while starting (the network-switch shortcut doesn't apply to it).
    private var retryAfterCrash = false
    /// Crashes while starting in a row, kept in the marker file across extension restarts (a crash ends the process).
    private var crashes = 0

    /// Exists while a node starts (and its first minute). A Go panic inside tsnet kills the whole extension, VPN
    /// included; if the extension died with this file present, the next start leaves the tailnet off instead of
    /// crashing again and again.
    private var startingMarker: URL { store.dir.appendingPathComponent("tailnet_starting") }

    var enabled: Bool { info.enabled }
    var running: Bool { info.running }

    /// Reads the settings now (the tunnel starts) and on every change.
    func bind() {
        ending = false
        Task { await apply() }
        if pollTask == nil { pollTask = Task { [weak self] in await self?.pollLoop() } }
    }

    /// Set while the tunnel stops: waiting for an exit node ends at once (iOS doesn't wait 25 s for a stop, and turning
    /// ResProxy on again waits for it).
    private var ending = false

    /// The node again (the user's Restart with an exit node: a hanging node looks ready and only a restart helps).
    func restart() async {
        guard info.enabled else { return }
        log.info("tailnet: restarting the node")
        await apply(force: true)
    }

    /// Settings saved by the app: debounced (text fields save as you type; every spec change restarts the node).
    func settingsChanged() {
        let next = currentSpec()
        guard next != spec else { return }
        debounce?.cancel()
        debounce = Task { [weak self] in
            try? await Task.sleep(nanoseconds: 1_500_000_000)
            guard let self, !Task.isCancelled else { return }
            await self.apply()
        }
    }

    /// The tunnel is stopping.
    func unbind() async {
        debounce?.cancel(); debounce = nil
        retryTask?.cancel(); retryTask = nil
        pollTask?.cancel(); pollTask = nil
        await lock.run { await stopLocked() }
        spec = nil
        info.running = false
        info.status = nil
        publish()
    }

    private func currentSpec() -> Spec {
        let t = store.settings().tailnet
        return Spec(enabled: t.enabled, hostname: Tailnet.hostname(t.hostname, model: UIDevice.current.model),
                    controlUrl: t.controlUrl.trimmingCharacters(in: .whitespaces), authKey: store.tailnetAuthKey(),
                    acceptRoutes: t.acceptRoutes)
    }

    /// Starts, restarts or stops the node to match the settings; `force` restarts it even when they didn't change.
    private func apply(force: Bool = false) async {
        await lock.run {
            let next = currentSpec()
            guard force || next != spec else { return }
            if force && !next.enabled { return }
            spec = next
            retryTask?.cancel(); retryTask = nil
            await stopLocked()
            info = TailnetInfo(enabled: next.enabled)
            defer { publish(); onChange?() }
            if !next.enabled {
                // Turned off: a marker left from earlier is stale, and turning it on again should just try.
                try? FileManager.default.removeItem(at: startingMarker)
                crashChecked = true
                retryDelay = 5
                return
            }
            if !crashChecked {
                crashChecked = true
                if let marker = try? String(contentsOf: startingMarker, encoding: .utf8) {
                    try? FileManager.default.removeItem(at: startingMarker)
                    // A crash loop is what this guards against: wait (2, 4, 8 min) and try again, the count going into
                    // the marker of that start; after 3 crashes in a row it stays off until turned off and on.
                    crashes = (marker.split(separator: " ").dropFirst().first.flatMap { Int($0) } ?? 0) + 1
                    if crashes > 3 {
                        log.warning("tailnet: the tunnel ended while the tailnet was starting, \(crashes - 1) times in a row; leaving it off")
                        info.error = "The VPN stopped unexpectedly every time the tailnet was starting (out of memory or a crash), so the tailnet stays off. Turn it off and on to try again."
                        crashes = 0
                        return
                    }
                    let wait = 60 * pow(2, Double(crashes))
                    log.warning("tailnet: the tunnel ended while the tailnet was starting last time; trying again in \(Int(wait / 60)) min")
                    info.error = "The VPN stopped unexpectedly while the tailnet was starting last time (out of memory or a crash). Trying again in \(Int(wait / 60)) minutes."
                    scheduleRetry(after: wait, crash: true)
                    return
                }
            }
            try? FileManager.default.createDirectory(at: store.tailnetDir, withIntermediateDirectories: true)
            try? Data("\(nowMs()) \(crashes)".utf8).write(to: startingMarker)
            do {
                // Throws while the Keychain can't be read (before the first unlock): retried like a failed start,
                // never a new key that would orphan the node's saved state.
                let stateKey = try store.tailnetStateKey()
                _ = try await Bridge.call("tailnetStart", [
                    "dir": store.tailnetDir.path, "hostname": next.hostname, "authKey": next.authKey,
                    "controlUrl": next.controlUrl, "stateKey": stateKey, "acceptRoutes": next.acceptRoutes,
                    "exitNode": desiredExit,
                ])
                exitSet = desiredExit
                info.running = true
                retryDelay = 5
                crashes = 0 // the marker of this start keeps the count until the node has run a minute
                fastSince = Date()
                nodeStartedAt = Date(); netmapSeen = false
                log.info("tailnet: started as \(next.hostname) (\(next.controlUrl.isEmpty ? "Tailscale" : next.controlUrl))")
                acceptSent = nil
                await applyAcceptLocked()
                settleTask?.cancel()
                settleTask = Task { [weak self] in
                    try? await Task.sleep(nanoseconds: 60_000_000_000)
                    guard let self, !Task.isCancelled else { return }
                    try? FileManager.default.removeItem(at: self.startingMarker)
                }
                await refresh()
            } catch {
                try? FileManager.default.removeItem(at: startingMarker)
                let wait = retryDelay
                retryDelay = min(retryDelay * 2, 120)
                log.warning("tailnet: start failed: \(error.localizedDescription); trying again in \(Int(wait)) s")
                let why = error.localizedDescription.trimmingCharacters(in: CharacterSet(charactersIn: ". "))
                info.error = "\(why). Trying again in \(Int(wait)) s."
                scheduleRetry(after: wait, crash: false)
            }
        }
    }

    /// Starts the node again after `after` seconds, unless the settings changed meanwhile (apply then does it) or it
    /// was turned off. Called with the lock held.
    private func scheduleRetry(after: TimeInterval, crash: Bool) {
        retryTask?.cancel()
        retryAfterCrash = crash
        retryTask = Task { [weak self] in
            try? await Task.sleep(nanoseconds: UInt64(after * 1_000_000_000))
            guard let self, !Task.isCancelled else { return }
            self.retryTask = nil // so apply() doesn't cancel the task it runs in
            log.info("tailnet: trying to start again")
            await self.apply(force: true)
        }
    }

    /// The tunnel is being stopped on purpose (iOS or the user): whatever happens next isn't a crash while starting.
    func stopping() {
        ending = true
        settleTask?.cancel(); settleTask = nil
        try? FileManager.default.removeItem(at: startingMarker)
    }

    private func stopLocked() async {
        settleTask?.cancel(); settleTask = nil
        if info.running {
            // Only a node that ran clears the marker: one left by a crashed extension must survive until the check.
            try? FileManager.default.removeItem(at: startingMarker)
            // keepRoute: while the tailnet stays on, tailnet addresses keep failing fast instead of reaching the proxy.
            _ = try? await Bridge.call("tailnetStop", ["keepRoute": spec?.enabled == true])
            log.info("tailnet: stopped")
        } else if spec?.enabled != true {
            _ = try? await Bridge.call("tailnetStop", ["keepRoute": false])
        }
        info.running = false
        exitSet = nil
        acceptSent = nil
    }

    /// Removes this device from the tailnet (the coordination server hears it while the node runs), turns the tailnet
    /// off and forgets the node and the auth key. Returns an error message, or nil.
    func logout() async -> String? {
        let err: String? = await lock.run {
            var e: String?
            if info.running {
                do { _ = try await Bridge.call("tailnetLogout") } catch { e = error.localizedDescription }
                info.running = false
                settleTask?.cancel(); settleTask = nil
                try? FileManager.default.removeItem(at: startingMarker)
            }
            spec = Spec(enabled: false, hostname: "", controlUrl: "", authKey: "")
            exitSet = nil
            store.clearTailnet() // turns the tailnet off (the settings change then finds nothing to do)
            info = TailnetInfo()
            return e
        }
        log.info("tailnet: removed from the tailnet" + (err.map { " (\($0))" } ?? ""))
        publish()
        onChange?()
        return err
    }

    /// Network switch: tell the node to re-check paths now.
    /// The path monitor's interface (every update) and whether it was a switch. Tailscale can't see switches from inside
    /// the tunnel by itself (the default route is our utun), so without this its paths stayed on the old network for
    /// minutes and dials to devices and subnet routes timed out.
    func networkChanged(iface: String?, switched: Bool) {
        if switched { switchedAt = Date(); fastSince = Date() }
        // A start that failed most likely failed for want of a network: a new one is worth trying now.
        if switched, retryTask != nil, !retryAfterCrash, !info.running {
            retryDelay = 5
            Task { await lock.run { if retryTask != nil, !retryAfterCrash, !info.running { scheduleRetry(after: 1, crash: false) } } }
        }
        let inject = switched && info.running
        Task { _ = try? await Bridge.call("tailnetNetworkChanged", ["iface": iface ?? "", "inject": inject]) }
    }

    /// The last network switch: dials failing right after one restart the node sooner (see watchDials).
    private var switchedAt = Date.distantPast
    /// The node started or the network switched: fast status polling for a while after.
    private var fastSince = Date.distantPast
    /// Start → first netmap (devices or this node's name), logged once per start; tailscale's own lines when slow.
    private var nodeStartedAt = Date.distantPast
    private var netmapSeen = true

    func recentLog() async -> String {
        (try? await Bridge.call("tailnetLog"))?["text"] as? String ?? ""
    }

    private func pollLoop() async {
        while !Task.isCancelled {
            await refresh()
            // A restarted node says "running" at once (saved state, its own name and DNS config included), before
            // control sent any device: poll fast until the first devices arrive (at most 30 s after a start or a
            // network switch), so routes and DNS reach the tunnel's settings within a second. Each poll serialises
            // every peer (hundreds with Mullvad): not faster than that, and not for longer.
            let st = info.status
            let fast = info.running && (st?.running != true || (st?.peers.isEmpty != false && Date().timeIntervalSince(fastSince) < 30))
            try? await Task.sleep(nanoseconds: fast ? 700_000_000 : 5_000_000_000)
        }
    }

    private func refresh() async {
        guard info.running, let out = try? await Bridge.call("tailnetStatus"), out["running"] as? Bool == true,
              let data = try? JSONSerialization.data(withJSONObject: out),
              let st = try? JSONDecoder().decode(TailnetStatus.self, from: data) else { return }
        let before = info.status
        info.status = st
        let sinceStart = Date().timeIntervalSince(nodeStartedAt)
        if !netmapSeen, st.running, !st.peers.isEmpty || sinceStart > 30 {
            netmapSeen = true
            let dt = sinceStart
            log.info(st.peers.isEmpty ? "tailnet: no devices 30 s after start"
                     : "tailnet: devices \(String(format: "%.1f", dt)) s after start, \(st.peers.count) of them")
            if dt > 3 {
                let keys = ["control", "dns", "DNS", "fallback", "bootstrap", "dial", "netcheck", "derp", "health", "netmap", "Login", "state"]
                let lines = await recentLog().split(separator: "\n").filter { l in keys.contains { l.contains($0) } }.suffix(60)
                if !lines.isEmpty { log.info("tailnet log (slow start):\n" + lines.joined(separator: "\n")) }
            }
        }
        if st.running {
            let name = st.shortName.isEmpty ? (st.ipv4 ?? "this iPhone") : st.shortName
            if store.tailnetJoined() != name { store.setTailnetJoined(name) }
        }
        let word = st.state + (st.ipv4.map { " " + $0 } ?? "")
        if word != lastLogged {
            lastLogged = word
            log.info("tailnet: \(word), \(st.peers.count) device(s)" + (st.error.isEmpty ? "" : "; \(st.error)"))
        }
        if Date().timeIntervalSince(summaryAt) > 15 * 60 {
            summaryAt = Date()
            log.info("tailnet: \(st.state), \(st.peers.filter(\.online).count)/\(st.peers.count) devices online, connections out \(st.outboundConns)")
        }
        watchDials(st)
        notifyPushes(st)
        if st != before { publish() }
        // DNS of the tailnet-only tunnel follows the suffix, device names and the tailnet's nameservers (light tunnel).
        if before?.running != st.running || Tailnet.matchDomains(before) != Tailnet.matchDomains(st) || before?.routes != st.routes
            || before?.dnsServers != st.dnsServers || before?.dnsDomains != st.dnsDomains {
            if before?.routes != st.routes, !st.routes.isEmpty { log.info("tailnet: subnet routes \(st.routes.joined(separator: ", "))") }
            onChange?()
        }
    }

    /// Dials to devices that keep failing while the node says it's running: its paths went stale (seen after several
    /// Wi-Fi ↔ cellular switches: nothing loaded until the tailnet was turned off and on). Logs them, and once per run
    /// of failures restarts the node, as that off/on did.
    private func watchDials(_ st: TailnetStatus) {
        if st.dialFails == 0 {
            // A restarted node starts with no failures too: only say so once something got through.
            if loggedFails > 0 && st.outboundConns > 0 { log.info("tailnet: dials work again"); loggedFails = 0 }
            if !restartedForFails { loggedFails = 0 }
            // A restarted node starts with no failures: only a dial that worked ends the run (a device that is
            // simply offline must not restart the node over and over).
            if st.outboundConns > 0 { restartedForFails = false }
            return
        }
        if st.dialFails >= loggedFails * 2 || loggedFails == 0 {
            loggedFails = st.dialFails
            log.info("tailnet: \(st.dialFails) dial(s) failed: \(st.dialError)")
        }
        let failingFor = Double(nowMs() - st.dialFailingAt) / 1000
        // Failures to one address are most likely that device being offline: a restart wouldn't help and would drop
        // every other tailnet connection.
        // Within 3 minutes of a network switch failures are most likely the switch (even to a single device, e.g.
        // a camera behind a subnet router): restart sooner and regardless of the 10-minute limit.
        let afterSwitch = Date().timeIntervalSince(switchedAt) < 180 && st.dialFailingAt >= Int64(switchedAt.timeIntervalSince1970 * 1000)
        let due = afterSwitch ? (st.dialFails >= 3 && failingFor >= 15)
            : (st.dialFails >= 3 && st.dialFailTargets >= 2 && failingFor >= 45 && Date().timeIntervalSince(watchdogAt) > 600)
        guard st.running, !restartedForFails, due else { return }
        if afterSwitch { switchedAt = .distantPast }
        restartedForFails = true
        watchdogAt = Date()
        log.warning("tailnet: dials keep failing for \(Int(failingFor)) s (\(st.dialError)); restarting the node")
        Task { [weak self] in
            guard let self else { return }
            let tail = await self.recentLog().split(separator: "\n").suffix(30)
            for line in tail { log.info("tailnet log: \(line)") }
            await self.apply(force: true)
        }
    }

    private func publish() { store.saveTailnet(info) }

    // MARK: config push (shared/FORMAT.md → Config push). Payloads hold secrets: never log or store them.

    /// The accept window last sent to the node (unix ms, 0 = closed); nil = not sent since the node started.
    private var acceptSent: Int64?
    private var pushesNotified = 0

    /// The app opened or closed "Accept configs" (`Notify.acceptChanged`).
    func acceptChanged() {
        Task { await lock.run { await applyAcceptLocked() } }
    }

    /// Opens or closes the node's push listener to match the App Group's window (after every node start too).
    private func applyAcceptLocked() async {
        guard info.running else { return }
        let until = store.acceptUntil() ?? 0
        guard until != acceptSent else { return }
        do {
            _ = try await Bridge.call("tailnetAcceptPushes", ["until": until, "name": Self.deviceName(store), "platform": "ios"])
            acceptSent = until
            log.info(until > 0 ? "tailnet: accepting configs for \((until - nowMs()) / 1000) s" : "tailnet: not accepting configs")
        } catch {
            log.warning("tailnet: accept configs: \(error.localizedDescription)")
        }
    }

    static func deviceName(_ store: SharedStore) -> String { store.pushDeviceName(fallback: UIDevice.current.name) }

    /// A push arrived: tell the user once (the app takes it when it opens).
    private func notifyPushes(_ st: TailnetStatus) {
        defer { pushesNotified = st.pushes }
        guard st.pushes > pushesNotified else { return }
        log.info("tailnet: a config push arrived (\(st.pushes) waiting)")
        let c = UNMutableNotificationContent()
        c.title = "Settings received"
        c.body = "Another device sent its ResProxy settings. Open ResProxy to look at them and apply."
        UNUserNotificationCenter.current().add(UNNotificationRequest(identifier: "config-push", content: c, trigger: nil))
    }

    func takePushes() async -> [TailnetPush] {
        guard info.running, let out = try? await Bridge.call("tailnetTakePushes"),
              let data = try? JSONSerialization.data(withJSONObject: out["pushes"] ?? []),
              let list = try? JSONDecoder().decode([TailnetPush].self, from: data) else { return [] }
        if !list.isEmpty {
            pushesNotified = 0
            UNUserNotificationCenter.current().removeDeliveredNotifications(withIdentifiers: ["config-push"])
        }
        return list
    }

    func pushTargets() async -> ([PushTarget]?, String?) {
        guard info.running else { return (nil, info.enabled ? "The tailnet is starting" : "The tailnet is off") }
        do {
            let out = try await Bridge.call("tailnetPushTargets")
            let data = try JSONSerialization.data(withJSONObject: out["targets"] ?? [])
            return (try JSONDecoder().decode([PushTarget].self, from: data), nil)
        } catch {
            return (nil, error.localizedDescription)
        }
    }

    /// Why not, or nil when delivered (the receiver answered ok).
    func sendPush(to peer: String, data: String) async -> String? {
        guard info.running else { return "The tailnet isn't running" }
        do {
            _ = try await Bridge.call("tailnetSendPush", ["peer": peer, "data": data])
            log.info("tailnet: pushed settings to \(peer)")
            return nil
        } catch {
            log.warning("tailnet: pushing settings to \(peer): \(error.localizedDescription)")
            return error.localizedDescription
        }
    }

    // MARK: exit node (EXIT hops)

    /// The exit-node pref as last sent to the node.
    private var exitSet: String?

    /// The exit node the chains in use need ("" = none). Owned by TunnelController: set when it builds a chain with an
    /// EXIT hop, cleared when it builds one without or stops. A restarted node starts with it.
    private(set) var desiredExit = ""

    /// Sets the exit node the chains need, now if the node runs (else at its next start).
    func useExit(_ id: String) async {
        desiredExit = id
        if info.running && exitSet != id { _ = await setExit(id) }
    }

    /// Sends a chain link to one of the user's devices (Android takes them); why not, or nil when delivered.
    func sendChain(to peer: String, link: String) async -> String? {
        guard info.running else { return "The tailnet isn't running" }
        do {
            _ = try await Bridge.call("tailnetSendShare", ["peer": peer, "text": link])
            log.info("tailnet: sent a chain to \(peer)")
            return nil
        } catch {
            log.warning("tailnet: sending a chain to \(peer): \(error.localizedDescription)")
            return error.localizedDescription
        }
    }

    /// Sets the node's exit node now; an error message or nil.
    func setExit(_ id: String) async -> String? {
        guard info.running else { return "The tailnet isn't running" }
        do {
            _ = try await Bridge.call("tailnetSetExit", ["node": id])
            if exitSet != id { log.info("tailnet: exit node \(id.isEmpty ? "none" : id)") }
            exitSet = id
            return nil
        } catch {
            log.warning("tailnet: setting the exit node: \(error.localizedDescription)")
            return error.localizedDescription
        }
    }

    /// Waits (up to `seconds`) until the node runs with `id` as its exit node and the exit route is in place. Nil when
    /// ready, else why not.
    func waitExit(_ id: String, name: String, seconds: Double = 25) async -> String? {
        desiredExit = id
        let deadline = Date().addingTimeInterval(seconds)
        var setErr: String?
        var lastSet = Date.distantPast
        while Date() < deadline {
            if info.running {
                // Again every few seconds while not ready: the bridge compares with tailscale's own pref and re-applies
                // one that got lost.
                if exitSet != id || Date().timeIntervalSince(lastSet) > 6 {
                    setErr = await setExit(id)
                    lastSet = Date()
                }
                if let out = try? await Bridge.call("tailnetStatus"), out["running"] as? Bool == true,
                   out["state"] as? String == "Running", out["exitNode"] as? String == id, out["exitReady"] as? Bool == true {
                    return nil
                }
            }
            try? await Task.sleep(nanoseconds: 500_000_000)
            if Task.isCancelled || ending { break }
        }
        if ending { return "ResProxy is being turned off" }
        if info.running { await logExitDebug() }
        if !info.enabled { return "Turn on the tailnet (Settings → Tailnet) to use the exit node “\(name)”" }
        if !info.running { return "The tailnet isn't running" + (info.error.map { ": \($0)" } ?? "") }
        if let setErr { return setErr }
        let online = store.exitNodes().first { $0.id == id }?.online
        return "Exit node “\(name)” isn't reachable" + (online == false ? " (offline)" : "")
    }

    /// What the node sees of its exit node, and tailscale's own lines about prefs, routes and exit nodes (diag.log).
    private func logExitDebug() async {
        let line = (try? await Bridge.call("tailnetExitDebug"))?["text"] as? String ?? "?"
        log.warning("tailnet exit node: \(line)")
        let keys = ["exit", "Exit", "prefs", "Reconfig", "route", "health", "netmap"]
        let lines = await recentLog().split(separator: "\n").filter { l in keys.contains { l.contains($0) } }.suffix(40)
        if !lines.isEmpty { log.info("tailnet log (exit):\n" + lines.joined(separator: "\n")) }
    }

    /// The devices that can be the exit node; also kept for the app's picker.
    func exitNodes() async -> ([TailnetExitNode]?, String?) {
        guard info.running else { return (nil, info.enabled ? "The tailnet is starting" : "The tailnet is off") }
        do {
            let out = try await Bridge.call("tailnetExitNodes")
            let data = try JSONSerialization.data(withJSONObject: out["nodes"] ?? [])
            let nodes = try JSONDecoder().decode([TailnetExitNode].self, from: data)
            store.saveExitNodes(nodes)
            return (nodes, nil)
        } catch {
            return (nil, error.localizedDescription)
        }
    }
}
