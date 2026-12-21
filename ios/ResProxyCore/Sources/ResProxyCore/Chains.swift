// Chains and rules (shared/FORMAT.md → Chains, Rules). A chain is the path apps' internet traffic takes: up to three
// hops (tailnet exit node, VPN, proxy), each kind once, a proxy only last.

import Foundation

public enum HopKind: String, Codable, CaseIterable, Sendable { case EXIT, VPN, PROXY }

public struct Hop: Codable, Equatable, Hashable, Sendable {
    public var kind: HopKind
    /// EXIT: the exit node's StableID and its name for display.
    public var exitNode = ""
    public var exitNodeName = ""
    /// VPN: `wg:<profile id>` or `mullvad:<code>`, as `AppSettings.vpnExit`.
    public var vpn = ""
    /// PROXY: as the legacy settings fields.
    public var provider: Provider = .IPROYAL
    public var proxyType: ProxyType = .RESIDENTIAL
    public var proxyId = ""
    public var location = Location()

    public init(kind: HopKind) { self.kind = kind }

    public static func exit(_ id: String, name: String) -> Hop { var h = Hop(kind: .EXIT); h.exitNode = id; h.exitNodeName = name; return h }
    public static func vpn(_ v: String) -> Hop { var h = Hop(kind: .VPN); h.vpn = v; return h }
    public static func proxy(_ p: Provider, _ t: ProxyType = .RESIDENTIAL, proxyId: String = "", location: Location = Location()) -> Hop {
        var h = Hop(kind: .PROXY); h.provider = p; h.proxyType = t; h.proxyId = proxyId; h.location = location; return h
    }

    struct UnknownKind: Error {}

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: AnyKey.self)
        guard let k = HopKind(rawValue: c.v("kind", "")) else { throw UnknownKind() }
        kind = k
        exitNode = c.v("exitNode", ""); exitNodeName = c.v("exitNodeName", "")
        vpn = c.v("vpn", "")
        provider = c.e("provider", .IPROYAL); proxyType = c.e("proxyType", .RESIDENTIAL)
        proxyId = c.v("proxyId", ""); location = c.v("location", Location())
    }
}

public struct ChainDns: Codable, Equatable, Hashable, Sendable {
    /// `DEFAULT`: the settings' `dns` (chains only); `AUTO`: the exit resolves; `TAILNET`: the tailnet's DNS settings
    /// (its nameservers and split DNS); `CUSTOM`: `servers`.
    public enum Mode: String, Codable, Sendable { case DEFAULT, AUTO, TAILNET, CUSTOM }
    public var mode: Mode = .DEFAULT
    /// `DnsServer.id`s, or literal addresses (an IP, `https://` DoH URL or `tls://` DoT address).
    public var servers: [String] = []

    public init(mode: Mode = .DEFAULT, servers: [String] = []) { self.mode = mode; self.servers = servers }

    /// The engine's DNS entry for the tailnet's own DNS settings.
    public static let tailnet = "tailnet"

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: AnyKey.self)
        mode = c.e("mode", Mode.DEFAULT)
        servers = c.strList("servers")
    }
}

/// A saved DNS server: `address` is `https://…` (DoH), `tls://host[:port]` (DoT) or an IP / ip:port (DNS over TCP).
public struct DnsServer: Codable, Equatable, Hashable, Identifiable, Sendable {
    public var id: String
    public var name: String
    public var address: String

    public init(id: String = randomId(8), name: String, address: String) { self.id = id; self.name = name; self.address = address }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: AnyKey.self)
        id = c.v("id", ""); if id.isEmpty { id = randomId(8) }
        name = c.v("name", ""); address = c.v("address", "").trimmingCharacters(in: .whitespaces)
    }

    public enum Kind: String, Sendable { case DOH, DOT, TCP }
    public var kind: Kind? { DnsServer.kind(address) }

    /// What an address is, nil if it is none of them (a bare hostname would need DNS itself).
    public static func kind(_ a: String) -> Kind? {
        if a.hasPrefix("https://"), a.count > 8 { return .DOH }
        if a.hasPrefix("tls://") {
            let host = a.dropFirst(6).split(separator: "/").first.map(String.init) ?? ""
            return host.isEmpty || host.contains(" ") ? nil : .DOT
        }
        return isIpServer(a) ? .TCP : nil
    }

    static func isIpServer(_ s: String) -> Bool {
        var host = s
        if s.hasPrefix("["), let end = s.firstIndex(of: "]") {
            host = String(s[s.index(after: s.startIndex)..<end])
        } else if s.filter({ $0 == ":" }).count == 1, let c = s.firstIndex(of: ":") {
            host = String(s[..<c])
        }
        let v4 = host.split(separator: ".", omittingEmptySubsequences: false)
        if v4.count == 4, v4.allSatisfy({ UInt8($0) != nil }) { return true }
        return host.contains(":") && host.allSatisfy { $0.isHexDigit || $0 == ":" || $0 == "." }
    }

    /// Ready-made servers offered when adding one.
    public static let presets: [DnsServer] = [
        DnsServer(id: "", name: "Cloudflare (DoH)", address: "https://cloudflare-dns.com/dns-query"),
        DnsServer(id: "", name: "Cloudflare (DoT)", address: "tls://one.one.one.one"),
        DnsServer(id: "", name: "Quad9 (DoH)", address: "https://dns.quad9.net/dns-query"),
        DnsServer(id: "", name: "Quad9 (DoT)", address: "tls://dns.quad9.net"),
        DnsServer(id: "", name: "Google (DoH)", address: "https://dns.google/dns-query"),
        DnsServer(id: "", name: "Google (DoT)", address: "tls://dns.google"),
        DnsServer(id: "", name: "Mullvad (DoH)", address: "https://dns.mullvad.net/dns-query"),
        DnsServer(id: "", name: "Mullvad (DoT)", address: "tls://dns.mullvad.net"),
    ]
}

public struct Chain: Codable, Equatable, Hashable, Identifiable, Sendable {
    public var id: String
    public var name: String
    public var hops: [Hop]
    public var dns = ChainDns()
    /// What a proxy exit's bad IP does on this chain; nil only before `normalizeChains` fills in the settings-wide value
    /// (chains saved before the field existed). Exits without a proxy always only warn.
    public var badIpAction: BadIpAction?
    /// The tailnet runs while this chain is the active one (always with an exit node hop); nil only before
    /// `normalizeChains` fills in the settings-wide `tailnet.enabled` (chains saved before the field existed).
    public var tailnet: Bool?

    public init(id: String = randomId(8), name: String, hops: [Hop], dns: ChainDns = ChainDns(), badIpAction: BadIpAction? = nil,
                tailnet: Bool? = nil) {
        self.id = id; self.name = name; self.hops = Chain.valid(hops); self.dns = dns; self.badIpAction = badIpAction
        self.tailnet = tailnet
    }

    /// The tailnet is on in this chain: switched on, or needed by its exit node hop.
    public var usesTailnet: Bool { tailnet == true || hop(.EXIT) != nil }

    /// Traffic goes through a bad IP with a warning instead of being blocked.
    public var warnOnly: Bool { badIpAction == .WARN || exit?.kind != .PROXY }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: AnyKey.self)
        id = c.v("id", ""); if id.isEmpty { id = randomId(8) }
        name = c.v("name", "")
        var list: [Hop] = []
        if var arr = try? c.nestedUnkeyedContainer(forKey: AnyKey("hops")) {
            while !arr.isAtEnd {
                if let h = try? arr.decode(Hop.self) { list.append(h) } else { _ = try? arr.decode(Skip.self) }
            }
        }
        hops = Chain.valid(list)
        dns = c.v("dns", ChainDns())
        badIpAction = (try? c.decodeIfPresent(String.self, forKey: AnyKey("badIpAction"))).flatMap { $0.flatMap(BadIpAction.init(rawValue:)) }
        tailnet = (try? c.decodeIfPresent(Bool.self, forKey: AnyKey("tailnet"))) ?? nil
    }

    private struct Skip: Decodable {}

    /// Each kind once, nothing after a proxy.
    public static func valid(_ hops: [Hop]) -> [Hop] {
        var out: [Hop] = []
        var seen = Set<HopKind>()
        for h in hops where seen.insert(h.kind).inserted {
            out.append(h)
            if h.kind == .PROXY { break }
        }
        return out
    }

    public func hop(_ k: HopKind) -> Hop? { hops.first { $0.kind == k } }
    public var exit: Hop? { hops.last }
    /// Kinds that can be inserted at `index` (0 = right after the device).
    public func insertable(at index: Int) -> [HopKind] {
        HopKind.allCases.filter { k in
            hop(k) == nil && (index == 0 || hops[index - 1].kind != .PROXY) && (k != .PROXY || index == hops.count)
        }
    }
}

public struct Rule: Codable, Equatable, Hashable, Identifiable, Sendable {
    public static let DIRECT = "DIRECT", BLOCK = "BLOCK"
    public var id = randomId(8)
    public var name = ""
    public var enabled = true
    /// Domains (subdomains included), IPs or CIDRs.
    public var match: [String] = []
    /// A `Chain.id`, `DIRECT` or `BLOCK`.
    public var target = Rule.DIRECT

    public init(id: String = randomId(8), name: String = "", enabled: Bool = true, match: [String] = [], target: String = Rule.DIRECT) {
        self.id = id; self.name = name; self.enabled = enabled; self.match = match; self.target = target
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: AnyKey.self)
        id = c.v("id", ""); if id.isEmpty { id = randomId(8) }
        name = c.v("name", ""); enabled = c.v("enabled", true)
        match = c.strList("match").map { $0.trimmingCharacters(in: .whitespaces).lowercased() }.filter { !$0.isEmpty }
        target = c.v("target", Rule.DIRECT)
    }
}

extension Rule {
    /// A typed or stored `match` entry as the relay gets it (shared/FORMAT.md → Rules, vector `rules.json` → normalize):
    /// a pasted URL becomes its host, `*.` / a port / a path go, an IP / CIDR stays; nil when nothing valid is left.
    public static func normalizeMatch(_ raw: String) -> String? {
        var t = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if t.isEmpty { return nil }
        if let r = t.range(of: "://"), t[..<r.lowerBound].range(of: "^[a-z][a-z0-9+.-]*$", options: .regularExpression) != nil {
            t = String(t[r.upperBound...])
        }
        if t.hasPrefix("[") {
            // [v6], [v6]:port, [v6]/path
            guard let end = t.firstIndex(of: "]") else { return nil }
            let inner = String(t[t.index(after: t.startIndex)..<end])
            return Tailnet.IPv6(inner) != nil && !inner.contains("%") ? inner : nil
        }
        if let slash = t.firstIndex(of: "/") {
            let addr = String(t[..<slash]), bits = String(t[t.index(after: slash)...])
            let v4 = Tailnet.IPv4(addr) != nil, v6 = !addr.contains("%") && Tailnet.IPv6(addr) != nil
            if (v4 || v6) && !bits.isEmpty && bits.allSatisfy({ $0.isASCII && $0.isNumber }) {
                // ip/prefix: a CIDR when the length fits, else nothing (never the bare IP: that would match less).
                guard bits.count <= 3, let n = Int(bits), n <= (v4 ? 32 : 128) else { return nil }
                return "\(addr)/\(n)"
            }
        }
        if let cut = t.firstIndex(where: { $0 == "/" || $0 == "?" || $0 == "#" }) { t = String(t[..<cut]) }
        if let at = t.lastIndex(of: "@") { t = String(t[t.index(after: at)...]) }
        if !t.contains("%"), Tailnet.IPv6(t) != nil { return t }
        if let colon = t.lastIndex(of: ":"), t.filter({ $0 == ":" }).count == 1 { t = String(t[..<colon]) }
        if t.hasPrefix("*.") { t.removeFirst(2) } else if t.hasPrefix(".") { t.removeFirst() }
        if t.hasSuffix(".") { t.removeLast() }
        if t.isEmpty { return nil }
        if Tailnet.IPv4(t) != nil { return t }
        let labels = t.split(separator: ".", omittingEmptySubsequences: false)
        let allowed = Set("abcdefghijklmnopqrstuvwxyz0123456789-_")
        for l in labels {
            guard (1...63).contains(l.count), l.allSatisfy({ allowed.contains($0) }), l.first != "-", l.last != "-" else { return nil }
        }
        // 999.1.1.1 and the like: numbers that aren't an address.
        if t.allSatisfy({ $0 == "." || ($0.isASCII && $0.isNumber) }) { return nil }
        return t
    }

    /// `normalizeMatch` over a list: valid entries once each, in order.
    public static func normalized(_ list: [String]) -> [String] {
        var seen = Set<String>()
        return list.compactMap(normalizeMatch).filter { seen.insert($0).inserted }
    }
}

public enum BadIpAction: String, Codable, CaseIterable, Sendable { case BLOCK, WARN }

extension AppSettings {
    /// The chain in use (`activeChain`, else the first).
    public var chain: Chain {
        chains.first { $0.id == activeChain } ?? chains.first ?? Chain(id: "main", name: "My chain", hops: [])
    }

    /// The chain the legacy fields describe: VPN (when chained) then the proxy.
    public func legacyChain() -> Chain {
        var hops: [Hop] = []
        if chainEnabled && !vpnExit.isEmpty { hops.append(.vpn(vpnExit)) }
        hops.append(.proxy(provider, proxyType, proxyId: proxyId, location: location))
        return Chain(id: "main", name: "My chain", hops: hops)
    }

    /// After decoding: never without a chain, a valid `activeChain`, legacy fields matching it.
    mutating func normalizeChains() {
        if chains.isEmpty { chains = [legacyChain()] }
        var ids = Set<String>()
        chains = chains.filter { ids.insert($0.id).inserted }
        if !chains.contains(where: { $0.id == activeChain }) { activeChain = chains[0].id }
        for i in chains.indices where chains[i].badIpAction == nil { chains[i].badIpAction = badIpAction }
        for i in chains.indices {
            if chains[i].tailnet == nil { chains[i].tailnet = tailnet.enabled }
            if chains[i].hop(.EXIT) != nil { chains[i].tailnet = true }
        }
        if dns.mode == .DEFAULT { dns.mode = .AUTO }
        mirrorLegacy()
    }

    /// Active chain → legacy fields (Chrome and older builds read those).
    public mutating func mirrorLegacy() {
        let c = chain
        if let p = c.hop(.PROXY) {
            provider = p.provider; proxyType = p.proxyType; proxyId = p.proxyId; location = p.location
        }
        if let v = c.hop(.VPN) { chainEnabled = true; vpnExit = v.vpn } else { chainEnabled = false }
        tailnet.enabled = tailnetNeeded
    }

    /// This device left the tailnet: off in every chain (chains with an exit node keep it, they can't run without).
    public mutating func tailnetOffEverywhere() {
        for i in chains.indices { chains[i].tailnet = false }
        tailnet.enabled = false
    }

    /// The tailnet node runs (while ResProxy is on): the active chain has it on, or a site rule sends traffic to a chain
    /// that does (its exit node, or tailnet names). `tailnet.enabled` mirrors this.
    public var tailnetNeeded: Bool {
        chain.usesTailnet || rules.contains { r in
            r.enabled && !r.match.isEmpty && chains.contains { $0.id == r.target && $0.usesTailnet }
        }
    }

    /// Legacy fields → active chain, for code that still edits them (proxy, location, VPN pickers).
    mutating func pushLegacy(from before: AppSettings) {
        guard let i = chains.firstIndex(where: { $0.id == activeChain }) else { return }
        var hops = chains[i].hops
        if provider != before.provider || proxyType != before.proxyType || proxyId != before.proxyId || location != before.location,
           let pi = hops.firstIndex(where: { $0.kind == .PROXY }) {
            hops[pi] = .proxy(provider, proxyType, proxyId: proxyId, location: location)
        }
        // The tailnet switch (Home card, Tailnet page, widget) turns it on or off in the active chain.
        if tailnet.enabled != before.tailnet.enabled { chains[i].tailnet = tailnet.enabled }
        if chainEnabled != before.chainEnabled || vpnExit != before.vpnExit {
            hops.removeAll { $0.kind == .VPN }
            if chainEnabled && !vpnExit.isEmpty {
                // Before the proxy (if any), otherwise last.
                hops.insert(.vpn(vpnExit), at: hops.firstIndex { $0.kind == .PROXY } ?? hops.count)
            }
        }
        chains[i].hops = Chain.valid(hops)
    }

    /// The DNS a chain uses: the settings' `dns` for `DEFAULT`, ids replaced by their servers' addresses (unknown ids
    /// dropped). Empty = automatic (the exit resolves).
    public func dnsAddresses(_ c: Chain) -> [String] {
        let d = c.dns.mode == .DEFAULT ? dns : c.dns
        if d.mode == .TAILNET { return [ChainDns.tailnet] }
        guard d.mode == .CUSTOM else { return [] }
        return d.servers.compactMap { e in
            if let s = dnsServers.first(where: { $0.id == e }) { return s.kind == nil ? nil : s.address }
            return DnsServer.kind(e) == nil ? nil : e
        }
    }

    /// The active chain runs as the light tunnel (shared/FORMAT.md → Chains, Direct): no hops, automatic or tailnet DNS
    /// and no site rule. Only the tailnet (and accepted subnet routes), when the chain has it on, goes into the tunnel,
    /// everything else straight out with the phone's own IP, which is still checked (warn only). With tailnet
    /// DNS the tunnel's DNS server asks the tailnet's nameservers directly. Anything that needs to see all traffic (rules,
    /// custom DNS servers) keeps the full tunnel.
    public var directLight: Bool {
        let d = dnsAddresses(chain)
        return chain.hops.isEmpty && (d.isEmpty || d == [ChainDns.tailnet])
            && !rules.contains { $0.enabled && !$0.match.isEmpty }
    }

    /// Chains (by name) that pick this saved server, and whether the default DNS does.
    public func usersOfDnsServer(_ id: String) -> (chains: [String], global: Bool) {
        (chains.filter { $0.dns.mode == .CUSTOM && $0.dns.servers.contains(id) }.map { $0.name.isEmpty ? "Unnamed" : $0.name },
         dns.servers.contains(id))
    }

    /// Removes a saved server and every pick of it; a custom list left empty becomes automatic.
    public mutating func removeDnsServer(_ id: String) {
        dnsServers.removeAll { $0.id == id }
        func strip(_ d: inout ChainDns) {
            d.servers.removeAll { $0 == id }
            if d.mode == .CUSTOM && d.servers.isEmpty { d.mode = .AUTO }
        }
        strip(&dns)
        for i in chains.indices { strip(&chains[i].dns) }
    }

    /// Chains with a VPN hop whose `vpn` value matches (a profile or account about to be removed).
    public func chainsUsingVpn(_ match: (String) -> Bool) -> [Chain] {
        chains.filter { c in c.hops.contains { $0.kind == .VPN && match($0.vpn) } }
    }

    /// What removing those VPN hops does to a chain, for the confirmation: "Home: connects to the proxy without a
    /// VPN", "Travel: connects directly".
    public func vpnRemovalEffects(_ match: (String) -> Bool) -> [String] {
        chainsUsingVpn(match).map { c in
            let rest = c.hops.filter { !($0.kind == .VPN && match($0.vpn)) }
            let name = c.name.isEmpty ? "Unnamed" : c.name
            if rest.isEmpty { return "\(name): connects directly (your real IP)" }
            return rest.last?.kind == .PROXY && rest.count == 1 ? "\(name): connects to the proxy without a VPN" : "\(name): loses its VPN hop"
        }
    }

    /// Removes matching VPN hops from every chain (the caller saves, so the chains win in `reconcile`).
    public mutating func removeVpnHops(_ match: (String) -> Bool) {
        for i in chains.indices { chains[i].hops.removeAll { $0.kind == .VPN && match($0.vpn) } }
    }

    /// A save: whichever side changed wins (chains when the chain list or the active chain changed, else the legacy
    /// fields), then the legacy fields mirror the active chain.
    public mutating func reconcile(before: AppSettings) {
        if chains == before.chains && activeChain == before.activeChain { pushLegacy(from: before) }
        normalizeChains()
        // Another place (a chain switch, a pushed or edited chain, the pickers) or back to residential: that place's
        // remembered session, or none (the tunnel makes one). The previous place's session must never follow along:
        // it would be saved under the new place and the place's own IP lost. The same place keeps its session (New IP).
        if proxyType == .RESIDENTIAL && (sessionKey != before.sessionKey || before.proxyType != .RESIDENTIAL) {
            self = restoreSession()
        }
    }
}

/// What the tunnel runs for the site rules (shared/FORMAT.md → Rules): the rule table and the extra chains to build.
public struct RulePlan: Equatable, Sendable {
    public struct Entry: Equatable, Sendable {
        public var match: [String]
        /// `DIRECT`, `BLOCK`, `DEFAULT` (the active chain) or a chain id.
        public var target: String
    }
    public var rules: [Entry] = []
    /// Chains to build besides the active one, in first-use order.
    public var chains: [Chain] = []
    /// Chains a rule names that can't run next to the active chain (their traffic is refused, never sent elsewhere):
    /// id → why.
    public var refused: [String: String] = [:]
    /// Chains whose VPN hop is the active chain's: they use its tunnel.
    public var sharesVpn: Set<String> = []
    /// The exit node the rule chains need while the active chain has none.
    public var exitNode: String?
    public init() {}
}

public extension AppSettings {
    /// One WireGuard tunnel and one exit node at a time (memory, and one exit-node setting per tailnet node): a rule
    /// chain may share the active chain's VPN or exit node, or bring its own when the active chain has none.
    func rulePlan() -> RulePlan {
        var plan = RulePlan()
        let active = chain
        var vpnInUse = active.hop(.VPN)?.vpn
        var exitInUse = active.hop(.EXIT)?.exitNode
        for r in rules where r.enabled {
            // Entries the relay couldn't parse are dropped here too (a rule saved before the editor normalized).
            let match = Rule.normalized(r.match)
            if match.isEmpty { continue }
            var target = r.target
            if target != Rule.DIRECT && target != Rule.BLOCK {
                if target == active.id {
                    target = "DEFAULT"
                } else if let c = chains.first(where: { $0.id == target }) {
                    if !plan.chains.contains(where: { $0.id == c.id }) && plan.refused[c.id] == nil {
                        let name = c.name.isEmpty ? "This chain" : "“\(c.name)”"
                        if c.hop(.VPN) != nil && c.hop(.EXIT) != nil {
                            plan.refused[c.id] = "\(name) has a VPN after an exit node, which isn't supported yet"
                        } else if let v = c.hop(.VPN)?.vpn, v != active.hop(.VPN)?.vpn, vpnInUse != nil {
                            plan.refused[c.id] = "\(name) needs a second VPN tunnel; only one VPN runs at a time (use the same VPN as the active chain)"
                        } else if let e = c.hop(.EXIT)?.exitNode, exitInUse != nil, e != exitInUse {
                            plan.refused[c.id] = "\(name) uses another exit node; only one exit node works at a time"
                        } else {
                            if let v = c.hop(.VPN)?.vpn {
                                if v == active.hop(.VPN)?.vpn { plan.sharesVpn.insert(c.id) } else { vpnInUse = v }
                            }
                            if let e = c.hop(.EXIT)?.exitNode, exitInUse == nil {
                                exitInUse = e
                                plan.exitNode = e
                            }
                            plan.chains.append(c)
                        }
                    }
                } else {
                    continue // the chain was deleted: the rule is skipped
                }
            }
            plan.rules.append(.init(match: match, target: target))
        }
        return plan
    }
}

extension AppSettings {
    /// A new chain like `id` ("<name> copy"), or like the active one ("Chain N") when nil: hops, DNS, Block / Warn only
    /// and the source's own tailnet setting. (Left out, the tailnet was filled from the global switch, which can be on
    /// for another chain: the active one, or one a site rule uses.)
    public func chainCopy(of id: String? = nil, name: String? = nil) -> Chain {
        let src = chains.first { $0.id == (id ?? activeChain) } ?? chain
        var n = 1
        while chains.contains(where: { $0.name == "Chain \(chains.count + n)" }) { n += 1 }
        return Chain(name: name ?? (id == nil ? "Chain \(chains.count + n)" : src.name + " copy"), hops: src.hops, dns: src.dns,
                     badIpAction: src.badIpAction, tailnet: src.tailnet)
    }
}
