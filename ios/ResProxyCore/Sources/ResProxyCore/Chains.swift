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
    public enum Mode: String, Codable, Sendable { case AUTO, CUSTOM }
    public var mode: Mode = .AUTO
    /// IPs (DNS over TCP through the chain) or `https://` DoH URLs.
    public var servers: [String] = []

    public init(mode: Mode = .AUTO, servers: [String] = []) { self.mode = mode; self.servers = servers }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: AnyKey.self)
        mode = c.e("mode", Mode.AUTO)
        servers = c.strList("servers")
    }
}

public struct Chain: Codable, Equatable, Hashable, Identifiable, Sendable {
    public var id: String
    public var name: String
    public var hops: [Hop]
    public var dns = ChainDns()
    /// What a proxy exit's bad IP does on this chain; nil only before `normalizeChains` fills in the settings-wide value
    /// (chains saved before the field existed). Exits without a proxy always only warn.
    public var badIpAction: BadIpAction?

    public init(id: String = randomId(8), name: String, hops: [Hop], dns: ChainDns = ChainDns(), badIpAction: BadIpAction? = nil) {
        self.id = id; self.name = name; self.hops = Chain.valid(hops); self.dns = dns; self.badIpAction = badIpAction
    }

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
        mirrorLegacy()
    }

    /// Active chain → legacy fields (Chrome and older builds read those).
    public mutating func mirrorLegacy() {
        let c = chain
        if let p = c.hop(.PROXY) {
            provider = p.provider; proxyType = p.proxyType; proxyId = p.proxyId; location = p.location
        }
        if let v = c.hop(.VPN) { chainEnabled = true; vpnExit = v.vpn } else { chainEnabled = false }
    }

    /// Legacy fields → active chain, for code that still edits them (proxy, location, VPN pickers).
    mutating func pushLegacy(from before: AppSettings) {
        guard let i = chains.firstIndex(where: { $0.id == activeChain }) else { return }
        var hops = chains[i].hops
        if provider != before.provider || proxyType != before.proxyType || proxyId != before.proxyId || location != before.location,
           let pi = hops.firstIndex(where: { $0.kind == .PROXY }) {
            hops[pi] = .proxy(provider, proxyType, proxyId: proxyId, location: location)
        }
        if chainEnabled != before.chainEnabled || vpnExit != before.vpnExit {
            hops.removeAll { $0.kind == .VPN }
            if chainEnabled && !vpnExit.isEmpty {
                // Before the proxy (if any), otherwise last.
                hops.insert(.vpn(vpnExit), at: hops.firstIndex { $0.kind == .PROXY } ?? hops.count)
            }
        }
        chains[i].hops = Chain.valid(hops)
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
    }
}
