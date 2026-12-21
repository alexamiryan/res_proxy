// What a scanned QR code, a pasted text, an opened file or a resproxy:// link holds (Settings → Import), and the chain
// share link (shared/FORMAT.md → Chain links).

import Foundation

public enum ImportContent: Equatable, Sendable {
    /// A wg-quick config (a VPN profile).
    case wireguard(config: String, name: String)
    /// Proxy lines (`host:port:user:pass`, URLs, …), for an account's ISP / mobile list.
    case proxies(text: String, count: Int)
    /// A chain someone shared (resproxy://chain?d=…).
    case chain(ChainShare)
    /// An encrypted ResProxy backup (Settings → Backup & transfer imports it).
    case backup(String)
    case unknown
}

public enum Importer {
    public static func classify(_ raw: String, name: String = "") -> ImportContent {
        let text = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if text.isEmpty { return .unknown }
        if let share = ChainShare.parse(text) { return .chain(share) }
        if text.hasPrefix("resproxy-backup-v1:") { return .backup(text) }
        if text.contains("[Interface]"), (try? WireGuardConfig.parse(text)) != nil {
            return .wireguard(config: text, name: name.isEmpty ? wireguardName(text) : name)
        }
        let n = Providers.parseProxyList(text, provider: .IPROYAL, type: .ISP).count
        if n > 0 { return .proxies(text: text, count: n) }
        return .unknown
    }

    /// A name for a pasted / scanned config: its endpoint host (the first label), e.g. "nl-ams-wg-001".
    static func wireguardName(_ config: String) -> String {
        for line in config.split(separator: "\n") {
            let l = line.trimmingCharacters(in: .whitespaces)
            guard l.lowercased().hasPrefix("endpoint") else { continue }
            let v = l.split(separator: "=", maxSplits: 1).last.map { $0.trimmingCharacters(in: .whitespaces) } ?? ""
            let host = v.hasPrefix("[") ? String(v.dropFirst().prefix { $0 != "]" }) : String(v.split(separator: ":").first ?? "")
            if !host.isEmpty { return host.split(separator: ".").first.map(String.init) ?? host }
        }
        return "VPN"
    }
}

/// A chain as a link: `resproxy://chain?d=<base64url(JSON)>`. The VPN profile's config (its private key) travels only
/// when the sender ticks it; Mullvad hops carry the place only (each install uses its own Mullvad device).
public struct ChainShare: Codable, Equatable, Sendable {
    public var v = 1
    public var chain: Chain
    public var vpnProfile: VpnProfile?

    public init(chain: Chain, vpnProfile: VpnProfile? = nil) { self.chain = chain; self.vpnProfile = vpnProfile }

    public static let prefix = "resproxy://chain?d="

    public var link: String {
        let data = (try? JSONEncoder().encode(self)) ?? Data()
        let b64 = data.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
        return Self.prefix + b64
    }

    public static func parse(_ text: String) -> ChainShare? {
        let t = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard t.lowercased().hasPrefix(prefix) else { return nil }
        var b64 = String(t.dropFirst(prefix.count)).replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        if let amp = b64.firstIndex(of: "&") { b64 = String(b64[..<amp]) }
        while b64.count % 4 != 0 { b64 += "=" }
        guard let data = Data(base64Encoded: b64), let s = try? JSONDecoder().decode(ChainShare.self, from: data) else { return nil }
        return s
    }
}

public extension ChainShare {
    /// The link's VPN profile when the chain will use it (its VPN hop names an imported profile), else nil.
    var usedProfile: VpnProfile? {
        guard let p = vpnProfile, let h = chain.hop(.VPN), case .imported? = VpnExit.parse(h.vpn) else { return nil }
        return p
    }
}

public extension AppSettings {
    /// The share link's content for chain c: saved DNS servers become their addresses, a static proxy pick is dropped
    /// (the receiver picks its own), `profile` = the VPN hop's profile when the user chose to include it.
    func shareChain(_ c: Chain, profile: VpnProfile? = nil) -> ChainShare {
        var out = c
        for i in out.hops.indices where out.hops[i].kind == .PROXY { out.hops[i].proxyId = "" }
        if out.dns.mode == .CUSTOM {
            out.dns.servers = out.dns.servers.compactMap { e in dnsServers.first(where: { $0.id == e })?.address ?? e }
        }
        if out.badIpAction == nil { out.badIpAction = badIpAction }
        let vpnHop = out.hop(.VPN).flatMap { VpnExit.parse($0.vpn) }
        var p: VpnProfile?
        if let profile, case .imported(let id)? = vpnHop, id == profile.id { p = profile }
        return ChainShare(chain: out, vpnProfile: p)
    }

    /// Adds a shared chain under a new id (and a free name), with its VPN profile if it came along and isn't here yet.
    /// Returns the new chain's id and the profiles list to save (unchanged when nothing was added).
    mutating func importChain(_ share: ChainShare, profiles: [VpnProfile]) -> (id: String, profiles: [VpnProfile]) {
        var c = share.chain
        c.id = randomId(8)
        var name = c.name.isEmpty ? "Shared chain" : c.name
        if chains.contains(where: { $0.name == name }) {
            var n = 2
            while chains.contains(where: { $0.name == "\(name) \(n)" }) { n += 1 }
            name = "\(name) \(n)"
        }
        c.name = name
        var list = profiles
        // The link's profile replaces only a hop that names an imported profile: never a Mullvad hop (the preview
        // says "Mullvad se"; the saved chain must not tunnel through the link author's server instead).
        if let p = share.vpnProfile, let i = c.hops.firstIndex(where: { $0.kind == .VPN }),
           case .imported? = VpnExit.parse(c.hops[i].vpn) {
            let norm = { (s: String) in s.trimmingCharacters(in: .whitespacesAndNewlines) }
            if let same = list.first(where: { norm($0.config) == norm(p.config) }) {
                c.hops[i].vpn = VpnExit.imported(id: same.id).stringValue
            } else {
                let added = VpnProfile(name: p.name, config: p.config)
                list.append(added)
                c.hops[i].vpn = VpnExit.imported(id: added.id).stringValue
            }
        }
        // DNS addresses that match a saved server become that server again.
        c.dns.servers = c.dns.servers.map { a in dnsServers.first(where: { $0.address == a })?.id ?? a }
        c.hops = Chain.valid(c.hops)
        chains.append(c)
        return (c.id, list)
    }
}
