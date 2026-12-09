// Config push in the app (shared/FORMAT.md → Config push): the accept window, the LAN receiver's lifecycle, taking
// pushes the tunnel's tailnet node received, applying a push, and building / sending one. Payloads hold passwords and
// keys: never log them.

import Foundation
import ResProxyCore
import UIKit

/// A push waiting for the user's look in the preview.
struct IncomingPush: Identifiable {
    enum Via { case lan, tailnet }
    let id = UUID()
    let payload: PushPayload
    let via: Via
    /// The sender's tailnet name (tailnet), else the name it gave.
    let from: String
    /// Tailnet: the sender is the user's own device (from the node, never the payload). LAN: nil.
    let own: Bool?
}

/// The receiver's code dialog.
struct LanCodePrompt: Identifiable, Equatable {
    var id: String { code }
    let code: String
    let sender: String
}

/// A device to push to, from the LAN browser or the tailnet.
struct PushDestination: Identifiable, Hashable {
    enum Kind: Hashable { case lan(LanTarget), tailnet(PushTarget) }
    let kind: Kind
    var id: String {
        switch kind {
        case .lan(let t): return "lan:" + t.name
        case .tailnet(let t): return "ts:" + t.addr
        }
    }
    var name: String {
        switch kind {
        case .lan(let t): return t.name
        case .tailnet(let t): return t.name.isEmpty ? (t.device.isEmpty ? t.addr : t.device) : t.name
        }
    }
    var detail: String {
        switch kind {
        case .lan(let t): return "Local network" + Self.platform(t.platform)
        case .tailnet(let t): return "Tailnet" + Self.platform(t.platform.isEmpty ? t.os : t.platform)
        }
    }
    static func platform(_ p: String) -> String {
        switch p.lowercased() {
        case "ios": return " · iPhone"
        case "android": return " · Android"
        case "": return ""
        default: return " · " + p
        }
    }
}

extension AppModel {
    var deviceName: String { store.pushDeviceName(fallback: UIDevice.current.name) }

    func setUpPush() {
        lanReceiver.onCode = { [weak self] code, sender in self?.lanCode = LanCodePrompt(code: code, sender: sender) }
        lanReceiver.onPayload = { [weak self] data, sender in
            guard let self else { return }
            self.lanCode = nil
            do {
                let p = try Push.decode(data)
                self.incomingPushes.append(IncomingPush(payload: p, via: .lan, from: p.from.isEmpty ? sender : p.from, own: nil))
            } catch {
                self.pushNote = "Received settings that can't be read: \(error.localizedDescription)"
            }
        }
        lanReceiver.onEnded = { [weak self] why in
            guard let self else { return }
            self.lanCode = nil
            if let why { self.pushNote = "Nothing received: \(why)" }
        }
        lanReceiver.onError = { [weak self] e in self?.lanError = e }
        lanReceiver.onTooMany = { [weak self] in
            guard let self else { return }
            self.setAccepting(false)
            self.pushNote = "Turned off: several devices on this network started a push and stopped before sending. Turn it on again when you push."
        }
        scheduleAcceptEnd()
        updateLanReceiver()
    }

    // MARK: accept window

    var accepting: Bool { (acceptUntil ?? 0) > nowMs() }

    /// "Accept configs" on (10 minutes) or off; tells the tunnel's tailnet node and starts / stops the LAN listener.
    func setAccepting(_ on: Bool) {
        if demo {
            acceptUntil = on ? nowMs() + Push.windowMs : nil
        } else {
            acceptUntil = store.setAcceptUntil(on ? nowMs() + Push.windowMs : nil)
        }
        if on { pushNote = nil }
        scheduleAcceptEnd()
        updateLanReceiver()
    }

    private func scheduleAcceptEnd() {
        acceptTimer?.cancel()
        guard let until = acceptUntil, until > nowMs() else { acceptUntil = nil; return }
        acceptTimer = Task { [weak self] in
            try? await Task.sleep(nanoseconds: UInt64(max(0, until - nowMs())) * 1_000_000)
            guard !Task.isCancelled, let self else { return }
            // The tailnet listener closes itself at `until`; the LAN one here.
            self.acceptUntil = nil
            self.updateLanReceiver()
        }
    }

    /// The app came to the front or went away.
    func setForeground(_ fg: Bool) {
        foreground = fg
        if fg {
            acceptUntil = demo ? acceptUntil : store.acceptUntil()
            scheduleAcceptEnd()
            Task { await takeTailnetPushes() }
        }
        updateLanReceiver()
    }

    /// The LAN listener runs while the window is open and the app is in front.
    func updateLanReceiver() {
        if demo { return }
        if accepting && foreground {
            lanReceiver.start(name: deviceName)
        } else {
            lanReceiver.stop()
            lanCode = nil
            lanError = nil
        }
    }

    func cancelLanSession() {
        lanReceiver.cancelSession()
        lanCode = nil
    }

    // MARK: receiving over the tailnet

    func takeTailnetPushes() async {
        guard !takingPushes, isActive else { return }
        takingPushes = true
        defer { takingPushes = false }
        guard let r = await send(TunnelMessage(.takePushes)), let list = r.pushes else { return }
        for tp in list {
            do {
                let p = try Push.decode(Data(tp.data.utf8))
                incomingPushes.append(IncomingPush(payload: p, via: .tailnet, from: tp.from.isEmpty ? p.from : tp.from, own: tp.own))
            } catch {
                pushNote = "Settings from \(tp.from) can't be read: \(error.localizedDescription)"
            }
        }
    }

    // MARK: applying

    /// This device's state, as a push is applied to it.
    var pushState: PushState {
        PushState(settings: settings, accounts: accounts, apiKeys: apiKeys, vpnProfiles: vpnProfiles,
                  mullvadNumber: mullvad?.number ?? "", tailnetAuthKey: demo ? "" : store.tailnetAuthKey())
    }

    func discardPush(_ p: IncomingPush) {
        incomingPushes.removeAll { $0.id == p.id }
    }

    func applyPush(_ p: IncomingPush) async {
        incomingPushes.removeAll { $0.id == p.id }
        let pl = p.payload
        if demo { pushNote = "Settings from \(p.from) applied"; return }
        if pl.full {
            // Pushes still waiting in the tunnel would go with it.
            await takeTailnetPushes()
            if isActive { await disconnect() }
            await importPayload(pl.backup) { s, x in x = Push.fullSettings(pl, current: s) }
            let k = pl.tailnetAuthKey.trimmingCharacters(in: .whitespacesAndNewlines)
            if !k.isEmpty { store.saveTailnetAuthKey(k) }
            reload()
            pushNote = "Settings from \(p.from) applied — tap Connect to start"
            return
        }
        let cur = PushState(settings: store.settings(), accounts: store.accounts(), apiKeys: store.apiKeys(),
                            vpnProfiles: store.vpnProfiles(), mullvadNumber: store.mullvad()?.number ?? "",
                            tailnetAuthKey: store.tailnetAuthKey())
        let out = Push.merge(pl, into: cur)
        if pl.has(.PROVIDERS) && out.accounts != cur.accounts { store.saveAccounts(out.accounts) }
        if pl.has(.VPN) {
            if out.vpnProfiles != cur.vpnProfiles { store.saveVpnProfiles(out.vpnProfiles) }
            // The same number keeps this install's device; another one logs in on connect.
            if out.mullvadNumber != cur.mullvadNumber { store.saveMullvad(MullvadAccount(number: out.mullvadNumber)) }
        }
        if pl.has(.REPUTATION) && out.apiKeys != cur.apiKeys { store.saveApiKeys(out.apiKeys) }
        if pl.has(.TAILNET) && out.tailnetAuthKey != cur.tailnetAuthKey { store.saveTailnetAuthKey(out.tailnetAuthKey) }
        updateSettings { Push.mergeSettings(pl, into: &$0) }
        reload()
        if pl.has(.PROVIDERS) { for a in pl.backup.accounts { Task { await refreshCatalog(a.provider, force: true) } } }
        pushNote = "Settings from \(p.from) applied"
    }

    // MARK: sending

    /// This device's backup payload as a push would carry it (also for the parts' summaries).
    func ownPushBackup() -> (BackupPayload, String) {
        if demo {
            var b = BackupPayload()
            b.settings = settings; b.accounts = accounts; b.apiKeys = apiKeys; b.vpnProfiles = vpnProfiles
            b.mullvadNumber = mullvad?.number ?? ""
            return (b, "tskey-demo")
        }
        return (store.exportPayload(shareMullvadDevice: false), store.tailnetAuthKey())
    }

    func makePush(parts: Set<PushPart>, full: Bool) throws -> Data {
        let (b, k) = ownPushBackup()
        return try Push.encode(Push.make(b, tailnetAuthKey: k, from: deviceName, parts: parts, full: full))
    }

    /// Devices on the tailnet whose window is open (the tunnel probes them: 3–10 s). Nil with why when it can't.
    func pushTargets() async -> ([PushTarget]?, String?) {
        if demo {
            return ([PushTarget(addr: "100.64.25.74", device: "pixel-8", name: "Pixel 8", platform: "android")], nil)
        }
        guard let r = await send(TunnelMessage(.pushTargets)) else { return (nil, "ResProxy is off") }
        return (r.pushTargets, r.text)
    }

    /// Why not, or nil when delivered.
    func sendTailnetPush(to t: PushTarget, data: Data) async -> String? {
        if demo { try? await Task.sleep(nanoseconds: 800_000_000); return nil }
        guard let r = await send(TunnelMessage(.sendPush, peer: t.addr, text: String(decoding: data, as: UTF8.self))) else {
            return "Turn ResProxy on first: the tailnet runs inside the VPN"
        }
        return r.text
    }
}
