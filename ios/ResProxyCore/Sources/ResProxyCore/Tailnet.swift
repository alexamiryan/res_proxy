// Tailnet membership: ResProxy's own Tailscale node runs in the packet tunnel (tsnet in the Go bridge, see
// native/wgbridge/cmd/resproxy-helper/tailnet_ios.go), with the proxy on or off. Mirrors android/.../net/Tailnet.kt and
// vpn/TailnetController.kt. This file is the platform-neutral part: status model, routing and DNS rules, storage.

import Foundation
import Security

/// The node's status as the Go bridge reports it (`tailnetStatus`).
public struct TailnetStatus: Codable, Equatable, Sendable {
    /// ipn.State: NoState, NeedsLogin, NeedsMachineAuth, Stopped, Starting, Running.
    public var state = ""
    public var authUrl = ""
    public var ips: [String] = []
    public var dnsName = ""
    public var magicDnsSuffix = ""
    /// Unix ms; 0 = never / unknown.
    public var keyExpiry: Int64 = 0
    public var peers: [TailnetPeer] = []
    /// Accepted subnet routes of all devices (CIDRs, sorted), empty unless routes are accepted.
    public var routes: [String] = []
    public var error = ""
    public var inboundConns: Int64 = 0
    public var outboundConns: Int64 = 0
    /// Dials to known devices that failed since the last one that worked, the last error, and when the run of
    /// failures began (unix ms, 0 = none).
    public var dialFails: Int64 = 0
    public var dialError = ""
    public var dialFailingAt: Int64 = 0
    /// How many different addresses those failures were to.
    public var dialFailTargets = 0
    /// The exit node in use ("" = none) and whether internet traffic would go through it now.
    public var exitNode = ""
    public var exitReady = false
    /// The tailnet's DNS settings (admin console): global nameservers and split-DNS domains (DNS "Tailnet").
    public var dnsServers: [String] = []
    public var dnsDomains: [String] = []
    /// Config pushes waiting to be taken, and whether the push listener is open.
    public var pushes = 0
    public var acceptingPushes = false

    public init() {}

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: AnyKey.self)
        state = c.v("state", "")
        authUrl = c.v("authUrl", "")
        ips = c.v("ips", [String]())
        dnsName = c.v("dnsName", "")
        magicDnsSuffix = c.v("magicDnsSuffix", "")
        keyExpiry = c.v("keyExpiry", Int64(0))
        peers = c.v("peers", [TailnetPeer]())
        routes = c.v("routes", [String]())
        error = c.v("error", "")
        inboundConns = c.v("inboundConns", Int64(0))
        outboundConns = c.v("outboundConns", Int64(0))
        dialFails = c.v("dialFails", Int64(0))
        dialError = c.v("dialError", "")
        dialFailingAt = c.v("dialFailingAt", Int64(0))
        dialFailTargets = c.v("dialFailTargets", 0)
        exitNode = c.v("exitNode", "")
        exitReady = c.v("exitReady", false)
        dnsServers = c.v("dnsServers", [String]())
        dnsDomains = c.v("dnsDomains", [String]())
        pushes = c.int("pushes", 0)
        acceptingPushes = c.v("acceptingPushes", false)
    }

    public var running: Bool { state == "Running" }
    public var needsLogin: Bool { state == "NeedsLogin" || state == "NeedsMachineAuth" }
    /// This device's name to show: the first label of its MagicDNS name.
    public var shortName: String { dnsName.split(separator: ".").first.map(String.init) ?? "" }
    public var ipv4: String? { ips.first { !$0.contains(":") } ?? ips.first }
}

/// A device that can be the exit node (tailnetExitNodes): one of the user's own, or a Mullvad exit node of the tailnet.
public struct TailnetExitNode: Codable, Equatable, Hashable, Sendable, Identifiable {
    public var id = ""
    public var name = ""
    public var dnsName = ""
    public var online = false
    public var os = ""
    public var selected = false
    public var mullvad = false
    public var country = ""
    public var countryCode = ""
    public var city = ""
    public var cityCode = ""
    public var priority = 0

    public init(id: String, name: String, online: Bool = true, mullvad: Bool = false, country: String = "",
                countryCode: String = "", city: String = "") {
        self.id = id; self.name = name; self.online = online; self.mullvad = mullvad
        self.country = country; self.countryCode = countryCode; self.city = city
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: AnyKey.self)
        id = c.v("id", ""); name = c.v("name", ""); dnsName = c.v("dnsName", ""); online = c.v("online", false)
        os = c.v("os", ""); selected = c.v("selected", false); mullvad = c.v("mullvad", false)
        country = c.v("country", ""); countryCode = c.v("countryCode", ""); city = c.v("city", "")
        cityCode = c.v("cityCode", ""); priority = c.v("priority", 0)
    }

    /// What a hop shows: the device name, or a Mullvad node's place.
    public var label: String {
        if mullvad, !city.isEmpty { return "Mullvad · \(city), \(country)" }
        if mullvad, !country.isEmpty { return "Mullvad · \(country)" }
        let short = dnsName.split(separator: ".").first.map(String.init) ?? ""
        return short.isEmpty ? name : short
    }
}

public struct TailnetPeer: Codable, Equatable, Sendable, Identifiable {
    public var hostname = ""
    public var dnsName = ""
    public var ips: [String] = []
    public var online = false
    public var os = ""
    /// Subnets this device routes for us (accepted routes only).
    public var routes: [String] = []
    /// An exit node from the tailnet's Mullvad add-on: listed apart from own devices.
    public var mullvad = false

    public init(hostname: String = "", dnsName: String = "", ips: [String] = [], online: Bool = false, os: String = "",
                routes: [String] = [], mullvad: Bool = false) {
        self.hostname = hostname; self.dnsName = dnsName; self.ips = ips; self.online = online; self.os = os
        self.routes = routes; self.mullvad = mullvad
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: AnyKey.self)
        hostname = c.v("hostname", "")
        dnsName = c.v("dnsName", "")
        ips = c.v("ips", [String]())
        online = c.v("online", false)
        os = c.v("os", "")
        routes = c.v("routes", [String]())
        mullvad = c.v("mullvad", false)
    }

    public var id: String { dnsName.isEmpty ? hostname : dnsName }
    /// The name to type on the phone: the first label of the MagicDNS name.
    public var shortName: String {
        let s = dnsName.split(separator: ".").first.map(String.init) ?? ""
        return s.isEmpty ? hostname : s
    }
    public var ipv4: String? { ips.first { !$0.contains(":") } ?? ips.first }
}

/// What the app shows about the tailnet (from the tunnel's reply, or local state while the tunnel isn't running).
public struct TailnetInfo: Codable, Equatable, Sendable {
    public var enabled = false
    /// The node runs (it may still need a login).
    public var running = false
    public var status: TailnetStatus?
    public var error: String?

    public init(enabled: Bool = false, running: Bool = false, status: TailnetStatus? = nil, error: String? = nil) {
        self.enabled = enabled; self.running = running; self.status = status; self.error = error
    }
}

public enum Tailnet {
    /// Tailscale's DNS server address (inside 100.64/10).
    public static let dnsServer = "100.100.100.100"
    public static let v4Range = ("100.64.0.0", "255.192.0.0")
    public static let v6Range = ("fd7a:115c:a1e0::", 48)
    /// Tailscale's admin page for auth keys.
    public static let keysUrl = "https://login.tailscale.com/admin/settings/keys"

    /// An IP literal in Tailscale's ranges: 100.64.0.0/10 or fd7a:115c:a1e0::/48. Names need the node.
    public static func inRange(_ host: String) -> Bool {
        let h = host.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        if let v4 = IPv4(h) { return v4.0 == 100 && (v4.1 & 0xc0) == 64 }
        if let v6 = IPv6(h) { return v6.prefix(6).elementsEqual([0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0]) }
        return false
    }

    /// `resproxy-iphone` / `resproxy-ipad`. Tailscale appends a number when the name is taken.
    public static func defaultHostname(model: String) -> String {
        let m = model.lowercased().replacingOccurrences(of: "[^a-z0-9]+", with: "-", options: .regularExpression)
            .trimmingCharacters(in: CharacterSet(charactersIn: "-"))
        return String(("resproxy-" + (m.isEmpty ? "iphone" : m)).prefix(63))
    }

    /// The hostname the node gets: the user's (cleaned up like Tailscale does) or the default.
    public static func hostname(_ setting: String, model: String) -> String {
        let h = setting.trimmingCharacters(in: .whitespaces).lowercased()
            .replacingOccurrences(of: "[^a-z0-9-]+", with: "-", options: .regularExpression)
            .trimmingCharacters(in: CharacterSet(charactersIn: "-"))
        return h.isEmpty ? defaultHostname(model: model) : String(h.prefix(63))
    }

    /// Auth keys start with `tskey-` (`tskey-auth-…`). Empty = sign in with a browser.
    public static func validAuthKey(_ key: String) -> Bool {
        let k = key.trimmingCharacters(in: .whitespacesAndNewlines)
        return k.hasPrefix("tskey-") && k.count > 12 && !k.contains(" ")
    }

    /// DNS domains the tailnet-only tunnel answers (proxy off): the MagicDNS suffix and every device's short name,
    /// so `nas` and `nas.tail1234.ts.net` resolve while everything else stays with the network's DNS.
    public static func matchDomains(_ st: TailnetStatus?) -> [String] {
        guard let st else { return [] }
        var out: [String] = []
        let suffix = st.magicDnsSuffix.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "."))
        if !suffix.isEmpty { out.append(suffix) }
        for name in st.peers.map(\.shortName) + [st.shortName] {
            let n = name.lowercased()
            if !n.isEmpty && !n.contains(".") && !out.contains(n) { out.append(n) }
        }
        return out
    }

    /// What the relay refuses while the node is down (bridge `tailnetNames`): the MagicDNS suffix and every known
    /// device's short name, lowercased, so `nas` / `nas.tail1234.ts.net` never go to the proxy or the LAN meanwhile.
    public static func downNames(_ st: TailnetStatus?) -> (suffix: String, names: [String]) {
        guard let st else { return ("", []) }
        let suffix = st.magicDnsSuffix.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "."))
        var names: [String] = []
        for p in st.peers {
            for n in [p.shortName, p.hostname] {
                let x = n.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "."))
                if !x.isEmpty && !x.contains(".") && !names.contains(x) { names.append(x) }
            }
        }
        let own = st.shortName.lowercased()
        if !own.isEmpty && !names.contains(own) { names.append(own) }
        return (suffix, names.sorted())
    }

    /// Sign-in expiry in days (nil: never / unknown); negative when expired.
    public static func expiryDays(_ st: TailnetStatus, now: Int64 = nowMs()) -> Int? {
        guard st.keyExpiry > 0 else { return nil }
        return Int((Double(st.keyExpiry - now) / 86_400_000).rounded(.down))
    }

    // MARK: address parsing (no Network.framework: ResProxyCore also builds for macOS tests)

    static func IPv4(_ s: String) -> (UInt8, UInt8, UInt8, UInt8)? {
        let p = s.split(separator: ".", omittingEmptySubsequences: false)
        guard p.count == 4 else { return nil }
        var b: [UInt8] = []
        for x in p {
            guard !x.isEmpty, x.count <= 3, x.allSatisfy(\.isNumber), let v = UInt8(x) else { return nil }
            b.append(v)
        }
        return (b[0], b[1], b[2], b[3])
    }

    static func IPv6(_ s: String) -> [UInt8]? {
        var addr = in6_addr()
        let h = s.split(separator: "%").first.map(String.init) ?? s
        guard h.contains(":"), inet_pton(AF_INET6, h, &addr) == 1 else { return nil }
        let mapped = withUnsafeBytes(of: &addr) { Array($0) }
        // ::ffff:a.b.c.d is IPv4.
        if mapped.prefix(10).allSatisfy({ $0 == 0 }) && mapped[10] == 0xff && mapped[11] == 0xff { return nil }
        return mapped
    }
}

// MARK: CIDR arithmetic (subnet routes in the tunnel's routes)

/// An IPv4 or IPv6 prefix.
public struct Cidr: Equatable, CustomStringConvertible, Sendable {
    public let bytes: [UInt8]
    public let bits: Int

    public init?(_ s: String) {
        let parts = s.split(separator: "/", maxSplits: 1, omittingEmptySubsequences: false).map(String.init)
        guard let first = parts.first, !first.isEmpty else { return nil }
        let addr: [UInt8]
        if let v4 = Tailnet.IPv4(first) { addr = [v4.0, v4.1, v4.2, v4.3] }
        else if let v6 = Tailnet.IPv6(first) { addr = v6 }
        else { return nil }
        let max = addr.count * 8
        let bits = parts.count == 2 ? (parts[1].allSatisfy { $0.isASCII && $0.isNumber } ? Int(parts[1]) : nil) : max
        guard let bits, bits >= 0, bits <= max else { return nil }
        self.init(bytes: addr, bits: bits)
    }

    init(bytes: [UInt8], bits: Int) {
        // Masked: host bits cleared.
        var b = bytes
        for i in 0..<b.count {
            let keep = max(0, min(8, bits - i * 8))
            b[i] &= keep == 0 ? 0 : UInt8(truncatingIfNeeded: 0xff << (8 - keep))
        }
        self.bytes = b
        self.bits = bits
    }

    public var isV4: Bool { bytes.count == 4 }
    public var address: String {
        if isV4 { return bytes.map(String.init).joined(separator: ".") }
        var a = in6_addr()
        withUnsafeMutableBytes(of: &a) { $0.copyBytes(from: bytes) }
        var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        inet_ntop(AF_INET6, &a, &buf, socklen_t(buf.count))
        return String(cString: buf)
    }
    /// IPv4 netmask (a.b.c.d).
    public var netmask: String {
        Cidr(bytes: [255, 255, 255, 255], bits: bits).bytes.map(String.init).joined(separator: ".")
    }
    public var description: String { "\(address)/\(bits)" }

    /// Whether `other` lies inside this prefix.
    public func contains(_ other: Cidr) -> Bool {
        other.bytes.count == bytes.count && other.bits >= bits && Cidr(bytes: other.bytes, bits: bits).bytes == bytes
    }
    public func overlaps(_ other: Cidr) -> Bool { contains(other) || other.contains(self) }

    /// This prefix minus `holes`: the fewest prefixes covering the rest.
    public func subtracting(_ holes: [Cidr]) -> [Cidr] {
        let hs = holes.filter { $0.bytes.count == bytes.count && overlaps($0) }
        if hs.isEmpty { return [self] }
        if hs.contains(where: { $0.contains(self) }) { return [] }
        var hi = bytes
        hi[bits / 8] |= UInt8(0x80 >> (bits % 8))
        return Cidr(bytes: bytes, bits: bits + 1).subtracting(hs) + Cidr(bytes: hi, bits: bits + 1).subtracting(hs)
    }
}

extension Tailnet {
    /// The tunnel's LAN-bypass exclusions with accepted subnet routes carved out, so those subnets go into the tunnel
    /// (and to the tailnet) instead of the local network.
    public static func excluding(_ lan: [String], routes: [String]) -> [Cidr] {
        let holes = routes.compactMap(Cidr.init)
        return lan.compactMap(Cidr.init).flatMap { $0.subtracting(holes) }
    }

    /// Accepted subnet routes minus the networks this device is on right now (its Wi-Fi's subnet): at home, a subnet
    /// router sharing the home network would otherwise pull the local network into the tunnel, and the iPhone's own
    /// local traffic with it (an Apple Watch's link through the iPhone, AirPlay, printers: UDP that the relay drops).
    /// Those addresses then go straight to the local network; away from home the route works as before.
    public static func routesOffLocal(_ routes: [String], local: [String]) -> [String] {
        let nets = local.compactMap(Cidr.init)
        // Only local networks inside the route are carved out: a local network wider than the route (a hotspot on
        // 10.0.0.0/8, a route 10.1.0.0/16) keeps the route, else its addresses would go to that network instead.
        return routes.compactMap(Cidr.init).flatMap { r in r.subtracting(nets.filter { r.contains($0) }) }.map(\.description)
    }
}

// MARK: storage (App Group + Keychain)

extension SharedStore {
    /// Auth key (`tskey-…`): used to log in without a browser; kept for re-login after expiry. Never in backups.
    public func tailnetAuthKey() -> String { secret("tailnetAuthKey", String.self) ?? "" }
    public func saveTailnetAuthKey(_ k: String) {
        let t = k.trimmingCharacters(in: .whitespacesAndNewlines)
        if t.isEmpty { deleteSecret("tailnetAuthKey") } else { setSecret("tailnetAuthKey", t) }
        Notify.post(Notify.settingsChanged)
    }

    /// AES-256 key (hex) of the node state file; created on first use. Per install, never in backups.
    /// Throws when the Keychain can't be read right now (e.g. before the first unlock): a new key then would orphan the
    /// node state encrypted with the old one (audit K7). Only a key that really isn't there is created.
    public func tailnetStateKey() throws -> String {
        var q = query("tailnetStateKey")
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: CFTypeRef?
        let st = SecItemCopyMatching(q as CFDictionary, &out)
        if st == errSecSuccess, let d = out as? Data, let k = try? JSONDecoder().decode(String.self, from: d), k.count == 64 { return k }
        guard st == errSecItemNotFound || st == errSecSuccess else {
            throw UserError("The tailnet's key isn't readable yet (Keychain error \(st)); unlock the iPhone")
        }
        var b = [UInt8](repeating: 0, count: 32)
        _ = SecRandomCopyBytes(kSecRandomDefault, b.count, &b)
        let k = b.map { String(format: "%02x", $0) }.joined()
        setSecret("tailnetStateKey", k)
        return k
    }

    /// tsnet's directory (encrypted node state `state.enc`, caches).
    public var tailnetDir: URL { file("tailnet") }

    /// This device's name in the tailnet once it has joined (ran logged in at least once), else nil: the Tailnet page
    /// shows the setup until then. Local only, cleared on logout.
    public func tailnetJoined() -> String? {
        let s = (try? String(contentsOf: file("tailnet_joined"), encoding: .utf8))?.trimmingCharacters(in: .whitespacesAndNewlines)
        return s?.isEmpty == false ? s : nil
    }
    public func setTailnetJoined(_ name: String?) {
        if let name {
            try? Data(name.utf8).write(to: file("tailnet_joined"), options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        } else {
            try? FileManager.default.removeItem(at: file("tailnet_joined"))
        }
    }

    /// Last tailnet state the tunnel wrote (the app reads it when the tunnel isn't answering).
    public func lastTailnet() -> TailnetInfo? { readJSON("tailnet.json", TailnetInfo.self) }
    public func saveTailnet(_ t: TailnetInfo) { writeJSON("tailnet.json", t) }

    /// Forgets this device: node state, auth key, joined name. The tailnet is turned off.
    public func clearTailnet() {
        try? FileManager.default.removeItem(at: tailnetDir)
        deleteSecret("tailnetAuthKey")
        deleteSecret("tailnetStateKey")
        setTailnetJoined(nil)
        saveTailnet(TailnetInfo())
        updateSettings { $0.tailnetOffEverywhere() }
    }
}

// MARK: hev's fake-IP DNS

/// hev's fake-IP pool: 198.19.0.0/16, never 100.64/10 (Tailscale's range). The relay's fakeIPRange (socks.go) covers
/// all of it. hev takes one /18 slice per start, a different one each time (see `Hev` in Tunnel/Native.swift).
public enum FakeIp {
    public static let slices: [(String, String)] = (0..<4).map { ("198.19.\($0 * 64).0", "255.255.192.0") }
    /// Names hev keeps mapped; must fit a slice (16 382 addresses).
    public static let cacheSize = 10_000

    public static func next(after last: Int?) -> Int { ((last ?? -1) + 1 + slices.count) % slices.count }

    /// Whether `ip` is in `slice` (a.b.c.d inside network/netmask).
    public static func contains(_ slice: Int, _ ip: String) -> Bool {
        guard let a = Tailnet.IPv4(ip), let n = Tailnet.IPv4(slices[slice].0), let m = Tailnet.IPv4(slices[slice].1) else { return false }
        return a.0 & m.0 == n.0 && a.1 & m.1 == n.1 && a.2 & m.2 == n.2 && a.3 & m.3 == n.3
    }
}

extension SharedStore {
    /// The slice for hev's next start (remembered in the App Group, so it changes across extension restarts too).
    public func nextFakeIpSlice() -> Int {
        let last = (try? String(contentsOf: file("hev_slice"), encoding: .utf8)).flatMap { Int($0.trimmingCharacters(in: .whitespacesAndNewlines)) }
        let n = FakeIp.next(after: last.map { min(max($0, 0), FakeIp.slices.count - 1) })
        try? Data("\(n)".utf8).write(to: file("hev_slice"), options: .atomic)
        return n
    }
}

/// Mullvad's exit nodes (the tailnet's Mullvad add-on) grouped the way Tailscale's app shows them: countries, then cities.
public struct ExitGroup: Identifiable, Equatable, Sendable {
    public var name: String
    public var code: String
    /// Best first (see `ExitGroup.best`).
    public var nodes: [TailnetExitNode]
    public var id: String { code + "|" + name }
    /// The node Tailscale picks for a place: online, then the highest Mullvad priority.
    public var best: TailnetExitNode? { nodes.first }

    static func ordered(_ nodes: [TailnetExitNode]) -> [TailnetExitNode] {
        nodes.sorted { a, b in
            if a.online != b.online { return a.online }
            if a.priority != b.priority { return a.priority > b.priority }
            return a.name < b.name
        }
    }

    /// Countries by name; each with all its nodes.
    public static func countries(_ nodes: [TailnetExitNode]) -> [ExitGroup] {
        Dictionary(grouping: nodes.filter(\.mullvad), by: \.country)
            .map { ExitGroup(name: $0.key.isEmpty ? "Other" : $0.key, code: $0.value.first?.countryCode ?? "", nodes: ordered($0.value)) }
            .sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
    }

    /// The cities of one country's nodes, by name.
    public static func cities(_ nodes: [TailnetExitNode]) -> [ExitGroup] {
        Dictionary(grouping: nodes, by: \.city)
            .map { ExitGroup(name: $0.key.isEmpty ? "Other" : $0.key, code: $0.value.first?.cityCode ?? "", nodes: ordered($0.value)) }
            .sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
    }

    /// The country's flag from its ISO code ("" when it isn't one).
    public static func flag(_ code: String) -> String {
        let up = code.uppercased()
        guard up.count == 2, up.unicodeScalars.allSatisfy({ $0.value >= 65 && $0.value <= 90 }) else { return "" }
        return String(String.UnicodeScalarView(up.unicodeScalars.compactMap { UnicodeScalar(127397 + $0.value) }))
    }
}
