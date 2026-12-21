// Config push (shared/FORMAT.md → Config push): copying all of the setup, or chosen parts, to another ResProxy install
// over the LAN or the tailnet. This file is the pure part: the payload, how each part is applied, the preview's
// summaries and warnings, and the LAN session (X25519, commit, 6-digit code, HKDF, AES-GCM) as a frame-in /
// frames-out state machine. The transports live in the app (Network.framework) and the tunnel (the bridge's tailnet).
// Payloads hold passwords and keys: never log them.

import CryptoKit
import Foundation

public enum PushPart: String, CaseIterable, Codable, Identifiable, Sendable {
    case PROVIDERS, VPN, REPUTATION, TAILNET, CHAINS, RULES, DNS, PROTECTION, CONNECTION
    public var id: String { rawValue }
    public var label: String {
        switch self {
        case .PROVIDERS: return "Providers"
        case .VPN: return "VPN"
        case .REPUTATION: return "IP reputation"
        case .TAILNET: return "Tailnet"
        case .CHAINS: return "Chains"
        case .RULES: return "Site rules"
        case .DNS: return "DNS"
        case .PROTECTION: return "Protection"
        case .CONNECTION: return "Connection"
        }
    }
    /// What the part carries, for the sender's checklist.
    public var carries: String {
        switch self {
        case .PROVIDERS: return "Proxy logins, ISP / mobile proxies, API tokens"
        case .VPN: return "VPN profiles and the Mullvad account (not its device)"
        case .REPUTATION: return "API keys and check / auto-rotate options"
        case .TAILNET: return "Auth key, coordination server, subnet routes"
        case .CHAINS: return "Saved chains and the DNS servers they use"
        case .RULES: return "The whole list"
        case .DNS: return "Saved DNS servers and the default DNS"
        case .PROTECTION: return "Kill switch, reconnect, LAN bypass, keep IP, alerts, health"
        case .CONNECTION: return "Protocol, sessions, gateways, split tunnelling"
        }
    }
}

public struct PushPayload: Codable, Equatable, Sendable {
    public var v = 1
    public var createdAt: Int64 = 0
    public var from = ""
    public var full = false
    /// Known parts only (unknown ones are dropped when decoding).
    public var parts: [PushPart] = []
    public var backup = BackupPayload()
    public var tailnetAuthKey = ""

    public init() {}

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: AnyKey.self)
        v = c.int("v", 1)
        createdAt = c.int64("createdAt", 0)
        from = c.v("from", "")
        full = c.v("full", false)
        var seen = Set<PushPart>()
        parts = c.strList("parts").compactMap(PushPart.init(rawValue:)).filter { seen.insert($0).inserted }
        backup = c.v("backup", BackupPayload())
        tailnetAuthKey = c.v("tailnetAuthKey", "")
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: AnyKey.self)
        try c.encode(v, forKey: AnyKey("v"))
        try c.encode(createdAt, forKey: AnyKey("createdAt"))
        try c.encode(from, forKey: AnyKey("from"))
        try c.encode(full, forKey: AnyKey("full"))
        try c.encode(parts.map(\.rawValue), forKey: AnyKey("parts"))
        try c.encode(backup, forKey: AnyKey("backup"))
        try c.encode(tailnetAuthKey, forKey: AnyKey("tailnetAuthKey"))
    }

    public func has(_ p: PushPart) -> Bool { full || parts.contains(p) }
}

public enum PushError: LocalizedError, Equatable {
    case tooBig, notAPush
    public var errorDescription: String? {
        switch self {
        case .tooBig: return "The settings are too big to send (over 1 MB)"
        case .notAPush: return "That isn't ResProxy settings"
        }
    }
}

/// The receiver's own state a push is applied to.
public struct PushState: Equatable, Sendable {
    public var settings: AppSettings
    public var accounts: [Account]
    public var apiKeys: ApiKeys
    public var vpnProfiles: [VpnProfile]
    public var mullvadNumber: String
    public var tailnetAuthKey: String
    public init(settings: AppSettings, accounts: [Account] = [], apiKeys: ApiKeys = ApiKeys(), vpnProfiles: [VpnProfile] = [],
                mullvadNumber: String = "", tailnetAuthKey: String = "") {
        self.settings = settings; self.accounts = accounts; self.apiKeys = apiKeys; self.vpnProfiles = vpnProfiles
        self.mullvadNumber = mullvadNumber; self.tailnetAuthKey = tailnetAuthKey
    }
}

public enum Push {
    /// LAN sessions that got the receiver's key but delivered nothing, per window, before it closes.
    public static let maxFailedSessions = 5

    public static let maxBytes = 1 << 20
    /// The tailnet listener's port, and the LAN listener's when it is free.
    public static let port: UInt16 = 47332
    public static let serviceType = "_resproxy._tcp"
    /// The accept window's longest run.
    public static let windowMs: Int64 = 10 * 60_000

    // MARK: building and reading

    /// The payload for `parts` (all of them when `full`) from this device's backup payload: settings sanitized, secrets
    /// only with their part, never a Mullvad device.
    public static func make(_ b: BackupPayload, tailnetAuthKey: String, from name: String, parts: Set<PushPart>, full: Bool,
                            now: Int64 = nowMs()) -> PushPayload {
        var p = PushPayload()
        p.createdAt = now
        p.from = name
        p.full = full
        p.parts = full ? PushPart.allCases : PushPart.allCases.filter { parts.contains($0) }
        p.backup = b
        p.backup.createdAt = now
        p.tailnetAuthKey = tailnetAuthKey
        sanitize(&p)
        return p
    }

    /// What may travel: the sender's settings without its connection state, secrets only with their part.
    static func sanitize(_ p: inout PushPayload) {
        p.backup.settings.wasConnected = false
        p.backup.settings.sessionId = ""
        p.backup.settings.sessions = [:]
        p.backup.settings.proxyId = ""
        p.backup.mullvadDevice = nil
        p.backup.chain = nil
        if !p.has(.PROVIDERS) { p.backup.accounts = [] }
        if !p.has(.REPUTATION) { p.backup.apiKeys = ApiKeys() }
        if !p.has(.VPN) { p.backup.vpnProfiles = []; p.backup.mullvadNumber = "" }
        if !p.has(.TAILNET) { p.tailnetAuthKey = "" }
    }

    public static func encode(_ p: PushPayload) throws -> Data {
        let e = JSONEncoder()
        e.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        let d = try e.encode(p)
        guard d.count <= maxBytes else { throw PushError.tooBig }
        return d
    }

    /// Reads a received payload; whatever the sender put there, secrets of parts it didn't list are dropped.
    public static func decode(_ data: Data) throws -> PushPayload {
        guard data.count <= maxBytes else { throw PushError.tooBig }
        guard let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any], obj["backup"] is [String: Any] else {
            throw PushError.notAPush
        }
        var p = try JSONDecoder().decode(PushPayload.self, from: data)
        if p.full { p.parts = PushPart.allCases }
        sanitize(&p)
        return p
    }

    // MARK: applying

    /// A partial push applied to the receiver's state (shared/FORMAT.md → Config push, the parts table). Settings are
    /// reconciled as `SharedStore.updateSettings` does.
    public static func merge(_ p: PushPayload, into s: PushState) -> PushState {
        var out = s
        let b = p.backup
        if p.has(.PROVIDERS) {
            for a in b.accounts {
                out.accounts.removeAll { $0.provider == a.provider }
                out.accounts.append(a)
            }
        }
        if p.has(.VPN) {
            out.vpnProfiles = upsert(out.vpnProfiles, b.vpnProfiles)
            let n = Mullvad.normalize(b.mullvadNumber)
            if !n.isEmpty { out.mullvadNumber = n }
        }
        if p.has(.REPUTATION) { out.apiKeys = b.apiKeys }
        if p.has(.TAILNET) {
            let k = p.tailnetAuthKey.trimmingCharacters(in: .whitespacesAndNewlines)
            if !k.isEmpty { out.tailnetAuthKey = k }
        }
        let before = out.settings
        mergeSettings(p, into: &out.settings)
        out.settings.reconcile(before: before)
        return out
    }

    /// The settings half of `merge`, without reconciling (`SharedStore.updateSettings` does that).
    public static func mergeSettings(_ p: PushPayload, into s: inout AppSettings) {
        let x = p.backup.settings
        if p.has(.REPUTATION) {
            s.recheckOnConnect = x.recheckOnConnect; s.autoRotate = x.autoRotate; s.rotateThreshold = x.rotateThreshold
        }
        if p.has(.TAILNET) {
            s.tailnet.controlUrl = x.tailnet.controlUrl; s.tailnet.acceptRoutes = x.tailnet.acceptRoutes
        }
        if p.has(.CHAINS) {
            var chains = s.chains
            for c in x.chains {
                if let i = chains.firstIndex(where: { $0.id == c.id }) {
                    chains[i] = keepingProxyIds(c, mine: chains[i])
                } else {
                    chains.append(c)
                }
            }
            s.chains = chains
            s.badIpAction = x.badIpAction
            let named = Set(x.chains.flatMap { $0.dns.servers })
            s.dnsServers = upsert(s.dnsServers, x.dnsServers.filter { named.contains($0.id) })
        }
        if p.has(.RULES) { s.rules = x.rules }
        if p.has(.DNS) {
            s.dnsServers = upsert(s.dnsServers, x.dnsServers)
            s.dns = x.dns
        }
        if p.has(.PROTECTION) {
            s.killSwitch = x.killSwitch; s.autoConnect = x.autoConnect; s.bypassLan = x.bypassLan; s.keepIp = x.keepIp
            s.balanceAlerts = x.balanceAlerts; s.lowTrafficMb = x.lowTrafficMb; s.lowDays = x.lowDays
            s.healthIntervalSec = x.healthIntervalSec
        }
        if p.has(.CONNECTION) { s.connection = x.connection }
    }

    /// A full push's settings (applied like a backup import): the sender's, except what stays this device's own: its
    /// ISP / mobile proxy choice (hops and `proxyId`, while they name a proxy of the pushed accounts), sessions, and
    /// the tailnet's hostname, inbound settings and on / off. On / off is a chain setting (`tailnet.enabled` mirrors
    /// the active chain), so the pushed active chain gets this device's value unless its exit node needs the tailnet.
    public static func fullSettings(_ p: PushPayload, current s: AppSettings) -> AppSettings {
        var x = p.backup.settings
        x.wasConnected = false
        x.sessionId = ""
        x.sessions = s.sessions
        let mine = Dictionary(s.chains.map { ($0.id, $0) }, uniquingKeysWith: { a, _ in a })
        x.chains = x.chains.map { c in mine[c.id].map { keepingProxyIds(c, mine: $0) } ?? c }
        x.tailnet.hostname = s.tailnet.hostname
        x.tailnet.acceptInbound = s.tailnet.acceptInbound
        x.tailnet.loopbackPorts = s.tailnet.loopbackPorts
        x.tailnet.controlRpc = s.tailnet.controlRpc
        if let i = x.chains.firstIndex(where: { $0.id == x.activeChain }), x.chains[i].hop(.EXIT) == nil {
            x.chains[i].tailnet = s.tailnet.enabled
        }
        x.normalizeChains()
        return x
    }

    /// `c` as pushed, but a PROXY hop keeps this device's `proxyId` when its chain of that id had a proxy hop of the
    /// same provider and type (each device picks its own ISP / mobile IP).
    static func keepingProxyIds(_ c: Chain, mine: Chain) -> Chain {
        var out = c
        guard let m = mine.hop(.PROXY), let i = out.hops.firstIndex(where: { $0.kind == .PROXY }),
              out.hops[i].provider == m.provider, out.hops[i].proxyType == m.proxyType else { return out }
        out.hops[i].proxyId = m.proxyId
        return out
    }

    static func upsert<T: Identifiable & Equatable>(_ list: [T], _ new: [T]) -> [T] {
        var out = list
        for n in new {
            if let i = out.firstIndex(where: { $0.id == n.id }) { out[i] = n } else { out.append(n) }
        }
        return out
    }

    // MARK: preview

    /// One line per part about what `b` (a payload's backup, or this device's own export) holds.
    public static func summary(_ part: PushPart, _ b: BackupPayload, tailnetAuthKey: String) -> String {
        let s = b.settings
        func plural(_ n: Int, _ w: String) -> String { "\(n) \(w)\(n == 1 ? "" : "s")" }
        switch part {
        case .PROVIDERS:
            let list = b.accounts.filter { $0.readyAny || !$0.apiToken.isEmpty || !$0.apiLogin.isEmpty || !$0.apiToken2.isEmpty }
            if list.isEmpty { return "No accounts" }
            return list.map { a in
                a.proxies.isEmpty ? a.provider.label : "\(a.provider.label) (\(a.proxies.count) \(a.proxies.count == 1 ? "proxy" : "proxies"))"
            }.joined(separator: ", ")
        case .VPN:
            var bits: [String] = []
            if !b.vpnProfiles.isEmpty { bits.append(plural(b.vpnProfiles.count, "profile")) }
            if !b.mullvadNumber.isEmpty { bits.append("Mullvad account") }
            return bits.isEmpty ? "Nothing" : bits.joined(separator: ", ")
        case .REPUTATION:
            let k = b.apiKeys
            let n = [k.abuseIpDb, k.ipqs, k.proxycheck, k.ipapiIs, k.scamalyticsKey].filter { !$0.isEmpty }.count
            return (n == 0 ? "No API keys" : plural(n, "API key")) + " · auto-rotate " + (s.autoRotate ? "on" : "off")
        case .TAILNET:
            let server = s.tailnet.controlUrl.isEmpty ? "Tailscale" : s.tailnet.controlUrl
            return (tailnetAuthKey.isEmpty ? "No auth key" : "Auth key") + " · \(server)" + (s.tailnet.acceptRoutes ? "" : " · no subnet routes")
        case .CHAINS:
            return s.chains.map { $0.name.isEmpty ? "Unnamed" : $0.name }.joined(separator: ", ")
        case .RULES:
            return s.rules.isEmpty ? "No rules (clears this device's)" : plural(s.rules.count, "rule")
        case .DNS:
            let mode: String
            switch s.dns.mode {
            case .AUTO, .DEFAULT: mode = "Automatic"
            case .TAILNET: mode = "Tailnet"
            case .CUSTOM: mode = "Custom"
            }
            return "Default \(mode) · " + plural(s.dnsServers.count, "saved server")
        case .PROTECTION:
            return (s.killSwitch ? "Kill switch on" : "Kill switch off") + (s.bypassLan ? " · LAN bypassed" : "")
                + (s.keepIp.isEmpty ? "" : " · keep IP: " + s.keepIp.map(\.shortLabel).joined(separator: ", "))
        case .CONNECTION:
            let c = s.connection
            let life = c.lifetimeMinutes >= 1440 ? "\(c.lifetimeMinutes / 1440) d" : "\(c.lifetimeMinutes) min"
            let gw = c.gateways.keys.sorted().compactMap { k in
                c.gateways[k].flatMap { g in g.host.isEmpty ? nil : "\(Provider(rawValue: k)?.label ?? k) gateway \(g.host):\(g.port)" }
            }
            return c.protocol.rawValue + (c.sticky ? " · sticky \(life)" : " · new IP per connection") + gw.map { " · " + $0 }.joined()
        }
    }

    /// What won't work right away after applying `p` to `s` (shown in the preview; applying still goes ahead).
    public static func warnings(_ p: PushPayload, into s: PushState) -> [String] {
        let after = p.full ? fullState(p, current: s) : merge(p, into: s)
        var out: [String] = []
        let pushedChains = p.has(.CHAINS) ? p.backup.settings.chains : []
        for c in pushedChains {
            let name = c.name.isEmpty ? "A chain" : "Chain “\(c.name)”"
            if let v = c.hop(.VPN) {
                switch VpnExit.parse(v.vpn) {
                case .imported(let id)?:
                    if !after.vpnProfiles.contains(where: { $0.id == id }) {
                        out.append("\(name) uses a VPN profile this device doesn't have: add it, or send VPN too")
                    }
                case .mullvad?:
                    if after.mullvadNumber.isEmpty { out.append("\(name) uses Mullvad: log in to Mullvad here, or send VPN too") }
                case nil: break
                }
            }
            if let x = c.hop(.PROXY), !(after.accounts.first { $0.provider == x.provider }?.ready(x.proxyType) ?? false) {
                out.append("\(name) uses \(x.provider.label) \(x.proxyType.shortLabel): add that account here, or send Providers too")
            }
        }
        if p.has(.RULES) {
            let ids = Set(after.settings.chains.map(\.id))
            let missing = p.backup.settings.rules.filter { $0.target != Rule.DIRECT && $0.target != Rule.BLOCK && !ids.contains($0.target) }
            if !missing.isEmpty {
                out.append("\(missing.count == 1 ? "1 rule uses a chain" : "\(missing.count) rules use chains") this device doesn't have: skipped until you add it, or send Chains too")
            }
        }
        out += redirects(p, into: s, after: after)
        if p.full { out.append("Replaces everything here and disconnects") }
        return out
    }

    /// What in `p` sends traffic or logins somewhere new (shared/FORMAT.md → Config push → Preview): gateway overrides,
    /// a replaced active chain, DIRECT rules, DNS servers and mode, the tailnet's coordination server.
    static func redirects(_ p: PushPayload, into s: PushState, after: PushState) -> [String] {
        var out: [String] = []
        let x = p.backup.settings, mine = s.settings
        if p.has(.CONNECTION) {
            for k in x.connection.gateways.keys.sorted() {
                guard let g = x.connection.gateways[k], !g.host.trimmingCharacters(in: .whitespaces).isEmpty,
                      mine.connection.gateways[k] != g else { continue }
                let name = Provider(rawValue: k)?.label ?? k
                out.append("Sends your \(name) proxy login to \(g.host):\(g.port) (gateway override)")
            }
        }
        if p.has(.CHAINS) || p.full {
            let before = mine.chain, now = after.settings.chain
            if now.id == before.id && now.hops != before.hops {
                out.append("Changes your active chain “\(now.name)”: \(route(now))")
            } else if now.id != before.id && p.full {
                out.append("Active chain becomes “\(now.name)”: \(route(now))")
            }
        }
        if p.has(.RULES) {
            let direct = x.rules.filter { $0.enabled && $0.target == Rule.DIRECT }.flatMap { $0.match }
            if !direct.isEmpty {
                let shown = direct.prefix(5).joined(separator: ", ") + (direct.count > 5 ? " +\(direct.count - 5)" : "")
                out.append("Sends \(shown) directly, with this device's own IP (DIRECT rule)")
            }
        }
        if p.has(.DNS) || p.has(.CHAINS) {
            let named = p.has(.DNS) ? x.dnsServers : x.dnsServers.filter { d in x.chains.contains { $0.dns.servers.contains(d.id) } }
            let addrs = named.map(\.address).filter { a in !mine.dnsServers.contains { $0.address == a } }
            if !addrs.isEmpty { out.append("DNS servers: \(addrs.joined(separator: ", "))") }
            if p.has(.DNS) && x.dns != mine.dns {
                let mode: String
                switch x.dns.mode {
                case .AUTO, .DEFAULT: mode = "Automatic"
                case .TAILNET: mode = "Tailnet DNS"
                case .CUSTOM:
                    let list = x.dns.servers.map { e in x.dnsServers.first { $0.id == e }?.address ?? e }
                    mode = list.isEmpty ? "Automatic" : list.joined(separator: ", ")
                }
                out.append("Default DNS becomes \(mode)")
            }
        }
        if p.has(.TAILNET) && x.tailnet.controlUrl != mine.tailnet.controlUrl {
            out.append("Tailnet coordination server: \(x.tailnet.controlUrl.isEmpty ? "Tailscale" : x.tailnet.controlUrl)")
        }
        return out
    }

    /// "Phone → Mullvad se → IPRoyal Residential → Internet".
    static func route(_ c: Chain) -> String {
        let hops = c.hops.map { h -> String in
            switch h.kind {
            case .EXIT: return "exit node " + (h.exitNodeName.isEmpty ? h.exitNode : h.exitNodeName)
            case .VPN:
                switch VpnExit.parse(h.vpn) {
                case .mullvad(let code)?: return "Mullvad " + code
                case .imported?: return "a VPN profile"
                case nil: return "VPN"
                }
            case .PROXY: return "\(h.provider.label) \(h.proxyType.shortLabel)"
            }
        }
        return (["Phone"] + (hops.isEmpty ? ["direct"] : hops) + ["Internet"]).joined(separator: " → ")
    }

    /// The state a full push leaves (for warnings and tests); the app applies it through its backup import.
    public static func fullState(_ p: PushPayload, current s: PushState) -> PushState {
        var out = PushState(settings: fullSettings(p, current: s.settings), accounts: p.backup.accounts, apiKeys: p.backup.apiKeys,
                            vpnProfiles: p.backup.vpnProfiles, mullvadNumber: Mullvad.normalize(p.backup.mullvadNumber),
                            tailnetAuthKey: s.tailnetAuthKey)
        let k = p.tailnetAuthKey.trimmingCharacters(in: .whitespacesAndNewlines)
        if !k.isEmpty { out.tailnetAuthKey = k }
        return out
    }
}

// MARK: - LAN session crypto

public enum PushCrypto {
    static let info = Data("resproxy-push-v1".utf8)

    /// base64 SHA-256 of the sender's public key.
    public static func commit(_ senderPublic: Data) -> String { Data(SHA256.hash(data: senderPublic)).base64EncodedString() }

    /// The 6 digits both sides show / type.
    public static func code(receiverPublic r: Data, senderPublic s: Data) -> String {
        let h = Array(SHA256.hash(data: Data("resproxy-push-code".utf8) + r + s))
        let n = (UInt32(h[0]) << 24 | UInt32(h[1]) << 16 | UInt32(h[2]) << 8 | UInt32(h[3])) % 1_000_000
        return String(format: "%06u", n)
    }

    /// The confirm code the sender shows before the data and the receiver's user types (shared/FORMAT.md → LAN transport,
    /// step 6–7): only the real sender's screen has it, so a payload from another device can't be applied.
    public static func confirm(receiverPublic r: Data, senderPublic s: Data) -> String {
        let h = Array(SHA256.hash(data: Data("resproxy-push-confirm".utf8) + r + s))
        let n = (UInt32(h[0]) << 24 | UInt32(h[1]) << 16 | UInt32(h[2]) << 8 | UInt32(h[3])) % 1_000_000
        return String(format: "%06u", n)
    }

    public static func key(_ own: Curve25519.KeyAgreement.PrivateKey, peer: Data, receiverPublic r: Data, senderPublic s: Data) throws -> SymmetricKey {
        let shared = try own.sharedSecretFromKeyAgreement(with: Curve25519.KeyAgreement.PublicKey(rawRepresentation: peer))
        return shared.hkdfDerivedSymmetricKey(using: SHA256.self, salt: r + s, sharedInfo: info, outputByteCount: 32)
    }

    /// QR pairing: HKDF-SHA256 over X25519 with salt secret ‖ Rqr ‖ Spub and info "resproxy-push-qr-v1".
    public static func qrKey(_ own: Curve25519.KeyAgreement.PrivateKey, peer: Data, secret: Data, receiverPublic r: Data,
                             senderPublic s: Data) throws -> SymmetricKey {
        let shared = try own.sharedSecretFromKeyAgreement(with: Curve25519.KeyAgreement.PublicKey(rawRepresentation: peer))
        return shared.hkdfDerivedSymmetricKey(using: SHA256.self, salt: secret + r + s, sharedInfo: Data("resproxy-push-qr-v1".utf8),
                                              outputByteCount: 32)
    }

    /// The id a QR code's receiver advertises over Bluetooth: SHA-256(Rqr)[0..4] as hex.
    public static func bleId(_ receiverPublic: Data) -> String {
        Array(SHA256.hash(data: receiverPublic)).prefix(4).map { String(format: "%02x", $0) }.joined()
    }

    /// (iv, ciphertext + tag), both raw.
    public static func seal(_ plain: Data, key: SymmetricKey, iv: Data? = nil) throws -> (iv: Data, data: Data) {
        let nonce = try iv.map { try AES.GCM.Nonce(data: $0) } ?? AES.GCM.Nonce()
        let box = try AES.GCM.seal(plain, using: key, nonce: nonce, authenticating: info)
        return (Data(nonce), box.ciphertext + box.tag)
    }

    public static func open(iv: Data, data: Data, key: SymmetricKey) throws -> Data {
        guard iv.count == 12, data.count >= 16 else { throw CryptoKitError.incorrectParameterSize }
        let box = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: iv), ciphertext: data.dropLast(16), tag: data.suffix(16))
        return try AES.GCM.open(box, using: key, authenticating: info)
    }
}

// MARK: - LAN frames and sessions

/// One line of the LAN protocol.
public enum PushFrame: Equatable, Sendable {
    case hello(name: String, platform: String)
    case commit(c: String, name: String)
    case key(String)
    case data(iv: String, d: String)
    /// QR pairing: the sender's key and the payload sealed to the window key (shared/FORMAT.md → QR pairing).
    case qr(k: String, iv: String, d: String)
    case ok
    case error(String)
    case cancel

    public func line() -> Data {
        var o: [String: Any]
        switch self {
        case .hello(let n, let p): o = ["t": "hello", "v": 1, "name": n, "platform": p]
        case .commit(let c, let n): o = ["t": "commit", "c": c, "name": n]
        case .key(let k): o = ["t": "key", "k": k]
        case .data(let iv, let d): o = ["t": "data", "iv": iv, "d": d]
        case .qr(let k, let iv, let d): o = ["t": "qr", "k": k, "iv": iv, "d": d]
        case .ok: o = ["t": "ok"]
        case .error(let m): o = ["t": "error", "m": m]
        case .cancel: o = ["t": "cancel"]
        }
        var d = (try? JSONSerialization.data(withJSONObject: o, options: [.sortedKeys, .withoutEscapingSlashes])) ?? Data()
        d.append(10)
        return d
    }

    /// nil: not a frame (or an unknown type).
    public static func parse(_ line: Data) -> PushFrame? {
        guard let o = try? JSONSerialization.jsonObject(with: line) as? [String: Any], let t = o["t"] as? String else { return nil }
        let s = { (k: String) in o[k] as? String ?? "" }
        switch t {
        case "hello": return .hello(name: s("name"), platform: s("platform"))
        case "commit": return .commit(c: s("c"), name: s("name"))
        case "key": return .key(s("k"))
        case "data": return .data(iv: s("iv"), d: s("d"))
        case "qr": return .qr(k: s("k"), iv: s("iv"), d: s("d"))
        case "ok": return .ok
        case "error": return .error(s("m"))
        case "cancel": return .cancel
        default: return nil
        }
    }
}

/// What a session step produced: frames to send, and what to tell the user.
public struct PushStep: Equatable, Sendable {
    public var send: [PushFrame] = []
    /// Show (receiver) or ask for (sender) the code now.
    public var code: String?
    /// Receiver: the decrypted payload's bytes (decode with `Push.decode`), only once the confirm code was typed.
    public var payload: Data?
    /// Sender: the confirm code to show while the receiver's user types it.
    public var confirm: String?
    /// Receiver: ask the user for the confirm code shown on the sending device (`triesLeft` of 3).
    public var askConfirm = false
    public var triesLeft: Int?
    /// The session ended badly (shown to the user); `done` = ended either way, close the connection.
    public var error: String?
    public var done = false
    public init() {}
    static func fail(_ why: String, tell: PushFrame? = nil) -> PushStep {
        var s = PushStep(); s.error = why; s.done = true; if let tell { s.send = [tell] }; return s
    }
}

/// The receiving side of one LAN session.
public final class PushReceiverSession {
    enum State { case start, waitCommit, waitKey, waitData, waitConfirm, done }
    private var state = State.start
    /// Decrypted, waiting for the user to type the confirm code (never handed out before that).
    private var pending: Data?
    private var confirmCode = ""
    private var tries = 0
    public static let confirmTries = 3
    private let priv: Curve25519.KeyAgreement.PrivateKey
    private let name: String, platform: String
    private var commit = ""
    private var rPub = Data()
    private var key: SymmetricKey?
    /// The sender's device name from its commit (not trusted: only for the code dialog).
    public private(set) var senderName = ""
    public private(set) var code: String?
    /// This side's key went out: from here the sender holds one guess at the code (shared/FORMAT.md: the receiver
    /// stops after `Push.maxFailedSessions` such sessions without a payload).
    public var revealedKey: Bool { !rPub.isEmpty }

    /// The window's QR key and secret: a `qr` frame sealed to them is accepted instead of the code exchange.
    private let qrWindow: PushQrWindow?
    /// The payload came through a QR session (no code was shown).
    public private(set) var viaQr = false

    public init(name: String, platform: String, privateKey: Curve25519.KeyAgreement.PrivateKey = .init(), qr: PushQrWindow? = nil) {
        self.name = name; self.platform = platform; priv = privateKey; qrWindow = qr
    }

    /// How long to wait for the sender's next frame (or, waiting for the confirm code, for the user).
    public var timeout: TimeInterval { state == .waitData || state == .waitConfirm ? 180 : 15 }
    /// Waiting for the user to type the confirm code.
    public var needsConfirm: Bool { state == .waitConfirm }

    public func start() -> PushStep {
        state = .waitCommit
        var s = PushStep(); s.send = [.hello(name: name, platform: platform)]; return s
    }

    public func handle(_ f: PushFrame?) -> PushStep {
        guard let f else { state = .done; return .fail("The other device sent something unexpected", tell: .error("bad frame")) }
        if case .cancel = f {
            let why = state == .waitData ? "Cancelled on the other device (was the code typed wrong?)" : "Cancelled on the other device"
            state = .done
            return .fail(why)
        }
        if case .error(let m) = f { state = .done; return .fail("The other device: \(m)") }
        switch (state, f) {
        case (.waitCommit, .qr(let k, let iv, let d)):
            state = .done
            guard let w = qrWindow else { return .fail("Not accepting configs any more", tell: .error("not accepting")) }
            guard let sPub = Data(base64Encoded: k), sPub.count == 32, let ivd = Data(base64Encoded: iv), let dd = Data(base64Encoded: d),
                  let key = try? PushCrypto.qrKey(w.key, peer: sPub, secret: w.secret, receiverPublic: w.publicKey, senderPublic: sPub),
                  let plain = try? PushCrypto.open(iv: ivd, data: dd, key: key) else {
                // Wrong or old QR code: reveals nothing, not a guess (128-bit secret).
                return .fail("A device sent settings for an old QR code", tell: .error("can't decrypt: scan the QR code shown now"))
            }
            guard plain.count <= Push.maxBytes else { return .fail(PushError.tooBig.localizedDescription, tell: .error("too big")) }
            // A captured frame sent again in the same window (shared/FORMAT.md → QR pairing → Replay).
            guard w.accept(sPub) else { return .fail("A device sent settings that were already received", tell: .error("already received")) }
            viaQr = true
            var s = PushStep(); s.payload = plain; s.send = [.ok]; s.done = true; return s
        case (.waitCommit, .commit(let c, let n)):
            commit = c; senderName = String(n.prefix(64))
            rPub = priv.publicKey.rawRepresentation
            state = .waitKey
            var s = PushStep(); s.send = [.key(rPub.base64EncodedString())]; return s
        case (.waitKey, .key(let k)):
            guard let sPub = Data(base64Encoded: k), sPub.count == 32, PushCrypto.commit(sPub) == commit,
                  let kk = try? PushCrypto.key(priv, peer: sPub, receiverPublic: rPub, senderPublic: sPub) else {
                state = .done
                return .fail("The other device's key didn't match what it promised", tell: .error("key doesn't match the commit"))
            }
            key = kk
            confirmCode = PushCrypto.confirm(receiverPublic: rPub, senderPublic: sPub)
            let c = PushCrypto.code(receiverPublic: rPub, senderPublic: sPub)
            code = c
            state = .waitData
            var s = PushStep(); s.code = c; return s
        case (.waitData, .data(let iv, let d)):
            state = .done
            guard let key, let ivd = Data(base64Encoded: iv), let dd = Data(base64Encoded: d),
                  let plain = try? PushCrypto.open(iv: ivd, data: dd, key: key) else {
                return .fail("Couldn't decrypt what the other device sent", tell: .error("can't decrypt"))
            }
            guard plain.count <= Push.maxBytes else { return .fail(PushError.tooBig.localizedDescription, tell: .error("too big")) }
            guard (try? Push.decode(plain)) != nil else { return .fail(PushError.notAPush.localizedDescription, tell: .error("not ResProxy settings")) }
            // Not delivered yet: the user types the code shown on the sender first (it proves which device sent it).
            pending = plain
            state = .waitConfirm
            var s = PushStep(); s.askConfirm = true; s.triesLeft = Self.confirmTries; return s
        default:
            state = .done
            pending = nil
            return .fail("The other device sent something unexpected", tell: .error("unexpected frame"))
        }
    }

    /// The confirm code the user typed: the payload and `ok` when it matches; a third wrong one ends the session (the
    /// payload is thrown away, the sender is told).
    public func confirm(_ typed: String) -> PushStep {
        guard state == .waitConfirm, let plain = pending else { return .fail("Not waiting for a code") }
        if typed.filter(\.isNumber) == confirmCode {
            state = .done; pending = nil
            var s = PushStep(); s.payload = plain; s.send = [.ok]; s.done = true; return s
        }
        tries += 1
        if tries >= Self.confirmTries {
            state = .done; pending = nil
            return .fail("The code didn't match three times: nothing was applied", tell: .error("wrong confirm code"))
        }
        var s = PushStep(); s.askConfirm = true; s.triesLeft = Self.confirmTries - tries; s.error = nil; return s
    }

    /// The user cancelled, or the 3 minutes ran out: the payload is thrown away.
    public func rejectConfirm(timedOut: Bool) -> PushStep {
        guard state == .waitConfirm else { return .fail("Not waiting for a code") }
        state = .done; pending = nil
        return timedOut ? .fail("The code wasn't typed in time: nothing was applied", tell: .error("confirm code timed out"))
            : .fail("Cancelled: nothing was applied", tell: .error("cancelled on the receiving device"))
    }
}

/// The sending side of one LAN session.
public final class PushSenderSession {
    enum State { case waitHello, waitKey, waitCode, waitResult, done }
    private var state = State.waitHello
    private let priv: Curve25519.KeyAgreement.PrivateKey
    private let name: String
    private let payload: Data
    private let iv: Data?
    private var rPub = Data()
    private var key: SymmetricKey?
    public private(set) var code: String?
    /// After the data went out: the code the receiver's user types (show it until the result arrives).
    public private(set) var confirmCode: String?
    /// From the receiver's hello.
    public private(set) var receiverName = ""
    public private(set) var receiverPlatform = ""

    /// QR pairing: the scanned receiver; the session sends one `qr` frame after the hello and needs no code.
    private let qrLink: PushQrLink?

    /// `payload`: the encoded PushPayload. `iv` only for tests.
    public init(name: String, payload: Data, privateKey: Curve25519.KeyAgreement.PrivateKey = .init(), iv: Data? = nil, qr: PushQrLink? = nil) {
        self.name = name; self.payload = payload; priv = privateKey; self.iv = iv; qrLink = qr
    }

    public var timeout: TimeInterval { 15 }
    /// Waiting for the user to type the code.
    public var needsCode: Bool { state == .waitCode }

    public func handle(_ f: PushFrame?) -> PushStep {
        guard let f else { state = .done; return .fail("The other device sent something unexpected", tell: .error("bad frame")) }
        if case .cancel = f { state = .done; return .fail("Cancelled on the other device") }
        if case .error(let m) = f { state = .done; return .fail("The other device: \(m)") }
        switch (state, f) {
        case (.waitHello, .hello(let n, let p)) where qrLink != nil:
            receiverName = n; receiverPlatform = p
            let q = qrLink!
            let sPub = priv.publicKey.rawRepresentation
            do {
                let key = try PushCrypto.qrKey(priv, peer: q.key, secret: q.secret, receiverPublic: q.key, senderPublic: sPub)
                let box = try PushCrypto.seal(payload, key: key, iv: iv)
                state = .waitResult
                var s = PushStep()
                s.send = [.qr(k: sPub.base64EncodedString(), iv: box.iv.base64EncodedString(), d: box.data.base64EncodedString())]
                return s
            } catch {
                state = .done
                return .fail("Couldn't encrypt: \(error.localizedDescription)", tell: .error("encrypt failed"))
            }
        case (.waitHello, .hello(let n, let p)):
            receiverName = n; receiverPlatform = p
            state = .waitKey
            var s = PushStep(); s.send = [.commit(c: PushCrypto.commit(priv.publicKey.rawRepresentation), name: name)]; return s
        case (.waitKey, .key(let k)):
            let sPub = priv.publicKey.rawRepresentation
            guard let r = Data(base64Encoded: k), r.count == 32,
                  let kk = try? PushCrypto.key(priv, peer: r, receiverPublic: r, senderPublic: sPub) else {
                state = .done
                return .fail("The other device sent a bad key", tell: .error("bad key"))
            }
            rPub = r; key = kk
            code = PushCrypto.code(receiverPublic: r, senderPublic: sPub)
            state = .waitCode
            var s = PushStep(); s.send = [.key(sPub.base64EncodedString())]; s.code = code; return s
        case (.waitResult, .ok):
            state = .done
            var s = PushStep(); s.done = true; return s
        default:
            state = .done
            return .fail("The other device sent something unexpected", tell: .error("unexpected frame"))
        }
    }

    /// The code the user typed: sends the data when it matches, else cancels.
    public func enter(_ typed: String) -> PushStep {
        guard state == .waitCode, let key, let code else { return .fail("Not waiting for a code") }
        let digits = typed.filter(\.isNumber)
        guard digits == code else {
            state = .done
            return .fail("The code doesn't match. Nothing was sent: try again and type the code shown on the other device.", tell: .cancel)
        }
        do {
            let box = try PushCrypto.seal(payload, key: key, iv: iv)
            state = .waitResult
            var s = PushStep(); s.send = [.data(iv: box.iv.base64EncodedString(), d: box.data.base64EncodedString())]
            s.confirm = PushCrypto.confirm(receiverPublic: rPub, senderPublic: priv.publicKey.rawRepresentation)
            confirmCode = s.confirm
            return s
        } catch {
            state = .done
            return .fail("Couldn't encrypt: \(error.localizedDescription)", tell: .error("encrypt failed"))
        }
    }

    /// The user gave up.
    public func cancel() -> PushStep { state = .done; return .fail("Cancelled", tell: .cancel) }

    /// Waiting for the receiver's answer after the data: its user types the confirm code (3 minutes there).
    public var resultTimeout: TimeInterval { confirmCode == nil ? 30 : 200 }
}

// MARK: - QR pairing

/// The receiver's QR key and secret for one accept window (memory only).
public struct PushQrWindow: Sendable {
    public let key: Curve25519.KeyAgreement.PrivateKey
    public let secret: Data
    public var publicKey: Data { key.publicKey.rawRepresentation }
    public var bleId: String { PushCrypto.bleId(publicKey) }
    private let seen = SeenKeys()
    public init(key: Curve25519.KeyAgreement.PrivateKey = .init(), secret: Data? = nil) {
        self.key = key
        self.secret = secret ?? Data((0..<16).map { _ in UInt8.random(in: 0...255) })
    }
    /// Remembers a sender key whose frame was accepted; false when it was already (a replayed frame).
    func accept(_ senderPublic: Data) -> Bool { seen.insert(senderPublic) }

    final class SeenKeys: @unchecked Sendable {
        private let lock = NSLock()
        private var keys = Set<Data>()
        func insert(_ k: Data) -> Bool { lock.withLock { keys.insert(k).inserted } }
    }
}

/// A pairing QR code's link: `resproxy://push?v=1&n=…&p=…&k=…&s=…&a=host:port,…&b=1` (shared/FORMAT.md → QR pairing).
public struct PushQrLink: Equatable, Hashable, Sendable {
    public var name: String
    public var platform: String
    public var key: Data
    public var secret: Data
    public var addrs: [String]
    public var ble: Bool
    public var bleId: String { PushCrypto.bleId(key) }

    public init(name: String, platform: String, key: Data, secret: Data, addrs: [String], ble: Bool) {
        self.name = name; self.platform = platform; self.key = key; self.secret = secret; self.addrs = addrs; self.ble = ble
    }

    /// Nil unless it's a resproxy://push link with a 32-byte key and a 16-byte secret.
    public init?(link: String) {
        guard let c = URLComponents(string: link.trimmingCharacters(in: .whitespacesAndNewlines)),
              c.scheme?.lowercased() == "resproxy", c.host?.lowercased() == "push" else { return nil }
        var q: [String: String] = [:]
        for i in c.queryItems ?? [] where q[i.name] == nil { q[i.name] = i.value ?? "" }
        guard let k = q["k"].flatMap(Self.unb64u), k.count == 32, let s = q["s"].flatMap(Self.unb64u), s.count == 16 else { return nil }
        name = String((q["n"] ?? "").prefix(64)); platform = q["p"] ?? ""; key = k; secret = s
        addrs = Array((q["a"] ?? "").split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter(Self.lanAddress).prefix(8))
        ble = q["b"] == "1"
    }

    public var link: String {
        var c = URLComponents()
        c.scheme = "resproxy"; c.host = "push"
        var items = [URLQueryItem(name: "v", value: "1"), URLQueryItem(name: "n", value: name), URLQueryItem(name: "p", value: platform),
                     URLQueryItem(name: "k", value: Self.b64u(key)), URLQueryItem(name: "s", value: Self.b64u(secret)),
                     URLQueryItem(name: "a", value: addrs.joined(separator: ","))]
        if ble { items.append(URLQueryItem(name: "b", value: "1")) }
        c.queryItems = items
        // URLComponents leaves "+" alone, which some decoders read as a space.
        c.percentEncodedQuery = c.percentEncodedQuery?.replacingOccurrences(of: "+", with: "%2B")
        return c.string ?? ""
    }

    /// `host:port` with a private or link-local IPv4 host (10/8, 172.16/12, 192.168/16, 169.254/16) and a port 1–65535:
    /// a link from anywhere must not make this device send its settings across the internet (shared/FORMAT.md → QR
    /// pairing, vector `filteredLink`).
    public static func lanAddress(_ a: String) -> Bool {
        guard let i = a.lastIndex(of: ":"), let ip = Tailnet.IPv4(String(a[..<i])) else { return false }
        let port = a[a.index(after: i)...]
        guard !port.isEmpty, port.count <= 5, port.allSatisfy({ $0.isASCII && $0.isNumber }), let n = Int(port), (1...65535).contains(n) else { return false }
        return ip.0 == 10 || (ip.0 == 172 && (16...31).contains(ip.1)) || (ip.0 == 192 && ip.1 == 168) || (ip.0 == 169 && ip.1 == 254)
    }

    static func b64u(_ d: Data) -> String {
        d.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    static func unb64u(_ s: String) -> Data? {
        var t = s.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while t.count % 4 != 0 { t += "=" }
        return Data(base64Encoded: t)
    }
}

// MARK: - tailnet transport (the tunnel's bridge) and the accept window

/// A push the tailnet node received (bridge `tailnetTakePushes`). `data` is the payload: never log it.
public struct TailnetPush: Codable, Equatable, Sendable {
    public var from = ""
    /// The sender is the node user's own untagged device (tsnet WhoIs, never the payload).
    public var own = false
    public var data = ""
    public var at: Int64 = 0
    public init(from: String, own: Bool, data: String, at: Int64) { self.from = from; self.own = own; self.data = data; self.at = at }
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: AnyKey.self)
        from = c.v("from", ""); own = c.v("own", false); data = c.v("data", ""); at = c.int64("at", 0)
    }
}

/// A tailnet device whose accept window is open (bridge `tailnetPushTargets`).
public struct PushTarget: Codable, Equatable, Hashable, Sendable {
    /// Tailnet IP; `device` its tailnet name; `name` / `platform` from its hello.
    public var addr = ""
    public var device = ""
    public var name = ""
    public var platform = ""
    public var os = ""
    public init(addr: String, device: String = "", name: String = "", platform: String = "", os: String = "") {
        self.addr = addr; self.device = device; self.name = name; self.platform = platform; self.os = os
    }
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: AnyKey.self)
        addr = c.v("addr", ""); device = c.v("device", ""); name = c.v("name", ""); platform = c.v("platform", ""); os = c.v("os", "")
    }
}

/// "Accept configs": open until `until` (unix ms). App Group `accept-configs.json`; never in settings or backups.
public struct AcceptWindow: Codable, Equatable, Sendable {
    public var until: Int64
    public init(until: Int64) { self.until = until }
}

extension SharedStore {
    /// The accept window's end while it is open, else nil.
    public func acceptUntil(now: Int64 = nowMs()) -> Int64? {
        guard let w = readJSON("accept-configs.json", AcceptWindow.self), w.until > now else { return nil }
        return w.until
    }

    /// This device's name for pushes (the hellos, Bonjour): its tailnet name, else its hostname setting, else `fallback`
    /// (the device's own name).
    public func pushDeviceName(fallback: String) -> String {
        if let j = tailnetJoined() { return j }
        let h = settings().tailnet.hostname.trimmingCharacters(in: .whitespaces)
        return h.isEmpty ? fallback : h
    }

    /// Opens the window for `Push.windowMs` (at most), or closes it (nil); tells the tunnel.
    @discardableResult
    public func setAcceptUntil(_ until: Int64?, now: Int64 = nowMs()) -> Int64? {
        let u = until.map { min($0, now + Push.windowMs) }
        if let u, u > now { writeJSON("accept-configs.json", AcceptWindow(until: u)) } else {
            try? FileManager.default.removeItem(at: file("accept-configs.json"))
        }
        Notify.post(Notify.acceptChanged)
        return acceptUntil(now: now)
    }
}
