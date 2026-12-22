import Foundation
import XCTest
@testable import ResProxyCore

final class ChainsTests: XCTestCase {
    func decode(_ json: String) throws -> AppSettings { try JSONDecoder().decode(AppSettings.self, from: Data(json.utf8)) }

    func testSchema3BuildsOneChainFromLegacyFields() throws {
        let s = try decode(#"{"schema":3,"provider":"GEONODE","location":{"country":"fr"},"chainEnabled":true,"vpnExit":"mullvad:se","proxyType":"RESIDENTIAL"}"#)
        XCTAssertEqual(s.schema, 4)
        XCTAssertEqual(s.chains.count, 1)
        XCTAssertEqual(s.activeChain, "main")
        XCTAssertEqual(s.chain.hops.map(\.kind), [.VPN, .PROXY])
        XCTAssertEqual(s.chain.hops[0].vpn, "mullvad:se")
        XCTAssertEqual(s.chain.hops[1].provider, .GEONODE)
        XCTAssertEqual(s.chain.hops[1].location.country, "fr")
        // Not chained: proxy only.
        XCTAssertEqual(try decode(#"{"schema":3,"chainEnabled":false,"vpnExit":"mullvad:se"}"#).chain.hops.map(\.kind), [.PROXY])
        // Fresh settings have a chain too.
        XCTAssertEqual(AppSettings().chain.hops.map(\.kind), [.PROXY])
    }

    func testHopsAreValidated() throws {
        let s = try decode(#"{"schema":4,"chains":[{"id":"a","name":"A","hops":[{"kind":"PROXY"},{"kind":"VPN"}]},{"id":"b","hops":[{"kind":"WARP"},{"kind":"EXIT","exitNode":"n1"},{"kind":"EXIT"},{"kind":"VPN","vpn":"wg:x"}]}],"activeChain":"zzz"}"#)
        XCTAssertEqual(s.chains[0].hops.map(\.kind), [.PROXY], "nothing after a proxy")
        XCTAssertEqual(s.chains[1].hops.map(\.kind), [.EXIT, .VPN], "unknown kind and repeats dropped")
        XCTAssertEqual(s.activeChain, "a", "unknown active chain = the first")
    }

    func testActiveChainMirrorsLegacyFields() throws {
        var s = AppSettings()
        let before = s
        s.chains.append(Chain(id: "x", name: "Mullvad only", hops: [.vpn("mullvad:de")]))
        s.chains.append(Chain(id: "y", name: "Geo", hops: [.exit("n1", name: "nas"), .proxy(.GEONODE, location: Location(country: "am"))]))
        s.activeChain = "x"
        s.reconcile(before: before)
        XCTAssertTrue(s.chainEnabled)
        XCTAssertEqual(s.vpnExit, "mullvad:de")
        let b2 = s
        s.activeChain = "y"
        s.reconcile(before: b2)
        XCTAssertFalse(s.chainEnabled)
        XCTAssertEqual(s.vpnExit, "mullvad:de", "kept when the chain has no VPN")
        XCTAssertEqual(s.provider, .GEONODE)
        XCTAssertEqual(s.location.country, "am")
    }

    func testLegacyEditsUpdateActiveChain() throws {
        var s = AppSettings()
        var before = s
        s.location = Location(country: "us", countryName: "United States")
        s.reconcile(before: before)
        XCTAssertEqual(s.chain.hop(.PROXY)?.location.country, "us")
        before = s
        s.chainEnabled = true; s.vpnExit = "mullvad:se"
        s.reconcile(before: before)
        XCTAssertEqual(s.chain.hops.map(\.kind), [.VPN, .PROXY])
        before = s
        s.chainEnabled = false
        s.reconcile(before: before)
        XCTAssertEqual(s.chain.hops.map(\.kind), [.PROXY])
    }

    func testInsertable() {
        let c = Chain(name: "c", hops: [.vpn("x"), .proxy(.IPROYAL)])
        XCTAssertEqual(c.insertable(at: 0), [.EXIT])
        XCTAssertEqual(c.insertable(at: 1), [.EXIT])
        XCTAssertEqual(c.insertable(at: 2), [])
        XCTAssertEqual(Chain(name: "e", hops: []).insertable(at: 0), [.EXIT, .VPN, .PROXY])
        XCTAssertEqual(Chain(name: "v", hops: [.vpn("x")]).insertable(at: 0), [.EXIT])
        XCTAssertEqual(Chain(name: "v", hops: [.vpn("x")]).insertable(at: 1), [.EXIT, .PROXY])
    }

    func testRulesDecode() throws {
        let s = try decode(#"{"schema":4,"rules":[{"match":[" Bank.Example.com ",""],"target":"DIRECT"},{"id":"r2","enabled":false,"match":["10.0.0.0/8"],"target":"c1"}],"badIpAction":"WARN"}"#)
        XCTAssertEqual(s.rules.count, 2)
        XCTAssertEqual(s.rules[0].match, ["bank.example.com"])
        XCTAssertFalse(s.rules[1].enabled)
        XCTAssertEqual(s.badIpAction, .WARN)
    }

    func testRemovingAVpnUpdatesEveryChain() {
        var s = AppSettings()
        let before = s
        s.chains = [Chain(id: "a", name: "Home", hops: [.vpn("wg:p1"), .proxy(.IPROYAL)]),
                    Chain(id: "b", name: "Travel", hops: [.vpn("wg:p1")]),
                    Chain(id: "c", name: "Other", hops: [.vpn("mullvad:se")])]
        s.activeChain = "a"
        s.reconcile(before: before)
        XCTAssertTrue(s.chainEnabled)
        let m: (String) -> Bool = { $0 == "wg:p1" }
        XCTAssertEqual(s.chainsUsingVpn(m).map(\.id), ["a", "b"])
        XCTAssertEqual(s.vpnRemovalEffects(m), ["Home: connects to the proxy without a VPN", "Travel: connects directly (your real IP)"])
        let b2 = s
        s.removeVpnHops(m)
        s.reconcile(before: b2)
        XCTAssertEqual(s.chains.map { $0.hops.map(\.kind) }, [[.PROXY], [], [.VPN]])
        XCTAssertFalse(s.chainEnabled) // the active chain has no VPN any more: legacy mirror follows
    }

    func testRulePlan() {
        var s = AppSettings()
        let main = Chain(name: "Main", hops: [.vpn("mullvad:se"), .proxy(.IPROYAL)])
        let sameVpn = Chain(name: "Same VPN", hops: [.vpn("mullvad:se")])
        let otherVpn = Chain(name: "Other VPN", hops: [.vpn("wg:abc"), .proxy(.GEONODE)])
        let exitA = Chain(name: "Home", hops: [.exit("nA", name: "nas")])
        let exitB = Chain(name: "Office", hops: [.exit("nB", name: "pc")])
        s.chains = [main, sameVpn, otherVpn, exitA, exitB]
        s.activeChain = main.id
        s.rules = [
            Rule(match: ["bank.com"], target: Rule.DIRECT),
            Rule(match: ["ads.com"], target: Rule.BLOCK),
            Rule(enabled: false, match: ["off.com"], target: Rule.BLOCK),
            Rule(match: ["a.com"], target: sameVpn.id),
            Rule(match: ["b.com"], target: otherVpn.id),
            Rule(match: ["c.com"], target: exitA.id),
            Rule(match: ["d.com"], target: exitB.id),
            Rule(match: ["e.com"], target: main.id),
            Rule(match: ["f.com"], target: "gone1234"),
            Rule(match: [], target: Rule.BLOCK),
        ]
        var p = s.rulePlan()
        XCTAssertEqual(p.rules.map(\.target), [Rule.DIRECT, Rule.BLOCK, sameVpn.id, otherVpn.id, exitA.id, exitB.id, "DEFAULT"])
        XCTAssertEqual(p.chains.map(\.id), [sameVpn.id, exitA.id])
        XCTAssertEqual(p.sharesVpn, [sameVpn.id])
        XCTAssertNotNil(p.refused[otherVpn.id]) // a second WireGuard tunnel
        XCTAssertNotNil(p.refused[exitB.id])    // a second exit node
        XCTAssertEqual(p.exitNode, "nA")        // the active chain has none

        // Active chain without a VPN: one rule chain may bring its own.
        s.chains[0].hops = [.exit("nB", name: "pc"), .proxy(.IPROYAL)]
        p = s.rulePlan()
        XCTAssertEqual(p.chains.map(\.id), [sameVpn.id, exitB.id]) // the first one takes the VPN slot
        XCTAssertNotNil(p.refused[otherVpn.id])
        XCTAssertTrue(p.sharesVpn.isEmpty)
        XCTAssertNil(p.exitNode)              // the active chain's exit node
        XCTAssertNotNil(p.refused[exitA.id])  // another exit node
    }

    /// shared/test-vectors/chain-links.json: the same links and import result as Android.
    func testChainLinkSharedVector() throws {
        let o = try JSONSerialization.jsonObject(with: Data(contentsOf: VEC.appendingPathComponent("chain-links.json"))) as! [String: Any]
        let share = try XCTUnwrap(ChainShare.parse(o["link"] as! String))
        let want = try JSONDecoder().decode(ChainShare.self, from: JSONSerialization.data(withJSONObject: o["share"]!))
        XCTAssertEqual(share, want)
        XCTAssertEqual(ChainShare.parse(o["extra"] as! String), share)
        for b in o["bad"] as! [String] { XCTAssertNil(ChainShare.parse(b), b) }
        XCTAssertEqual(ChainShare.parse(share.link), share)
        var s = try JSONDecoder().decode(AppSettings.self, from: JSONSerialization.data(withJSONObject: o["receiver"]!))
        let (id, profiles) = s.importChain(share, profiles: [])
        let c = try XCTUnwrap(s.chains.first { $0.id == id })
        let im = o["imported"] as! [String: Any]
        XCTAssertEqual(c.name, im["name"] as? String)
        XCTAssertEqual(c.dns.servers, im["dns"] as! [String])
        XCTAssertEqual(c.badIpAction?.rawValue, im["badIpAction"] as? String)
        XCTAssertEqual(c.hops.map(\.kind.rawValue), im["hopKinds"] as! [String])
        XCTAssertEqual(profiles.map(\.name), [im["vpnProfileName"] as! String])
        XCTAssertEqual(c.hop(.VPN)?.vpn, "wg:" + profiles[0].id)
    }

    /// shared/test-vectors/rules.json: the same plans as Android (the matcher there is Go's on iOS).
    func testRulePlanSharedVector() throws {
        let root = try JSONSerialization.jsonObject(with: Data(contentsOf: VEC.appendingPathComponent("rules.json"))) as! [String: Any]
        for c in root["cases"] as! [[String: Any]] {
            let name = c["name"] as! String
            let s = try JSONDecoder().decode(AppSettings.self, from: JSONSerialization.data(withJSONObject: c["settings"]!))
            let p = s.rulePlan()
            let want = c["plan"] as! [String: Any]
            // The plan carries normalized entries (normalizeMatch runs when the plan is made: "*.wild.example" → "wild.example").
            let rules = (want["rules"] as! [[String: Any]]).map { RulePlan.Entry(match: Rule.normalized($0["match"] as! [String]), target: $0["target"] as! String) }
            XCTAssertEqual(p.rules, rules, name)
            XCTAssertEqual(p.chains.map(\.id), want["chains"] as! [String], name)
            XCTAssertEqual(Set(p.refused.keys), Set(want["refused"] as! [String]), name)
            XCTAssertEqual(p.sharesVpn, Set(want["sharesVpn"] as! [String]), name)
            XCTAssertEqual(p.exitNode, want["exitNode"] as? String, name)
        }
    }

    /// shared/test-vectors/rules.json → normalize: what the editor and the plan keep of a typed entry.
    func testNormalizeMatchSharedVector() throws {
        let root = try JSONSerialization.jsonObject(with: Data(contentsOf: VEC.appendingPathComponent("rules.json"))) as! [String: Any]
        let cases = root["normalize"] as! [[String: Any]]
        XCTAssertFalse(cases.isEmpty)
        for c in cases {
            XCTAssertEqual(Rule.normalizeMatch(c["in"] as! String), c["out"] as? String, c["in"] as! String)
        }
    }

    /// A rule saved before the editor normalized (a URL with a path): the plan sends the host, drops what can't be
    /// parsed, and skips a rule left with nothing (the relay never gets an entry it would refuse the table for).
    func testRulePlanNormalizesStoredEntries() {
        var s = AppSettings()
        s.chains = [Chain(id: "a", name: "A", hops: [.proxy(.IPROYAL)])]
        s.activeChain = "a"
        s.rules = [Rule(id: "r1", match: ["example.com/login", "https://Bank.example/x", "999.1.1.1"], target: Rule.BLOCK),
                   Rule(id: "r2", match: ["exa mple", "-"], target: Rule.DIRECT)]
        s.reconcile(before: AppSettings())
        XCTAssertEqual(s.rulePlan().rules, [RulePlan.Entry(match: ["example.com", "bank.example"], target: Rule.BLOCK)])
    }

    func testBadIpActionPerChain() throws {
        // Chains without their own value take the settings-wide one; their own wins.
        let s = try decode(#"{"schema":4,"badIpAction":"WARN","chains":[{"id":"a","hops":[{"kind":"PROXY"}]},{"id":"b","hops":[{"kind":"PROXY"}],"badIpAction":"BLOCK"},{"id":"c","hops":[{"kind":"VPN","vpn":"wg:x"}],"badIpAction":"BLOCK"}]}"#)
        XCTAssertEqual(s.chains.map(\.badIpAction), [.WARN, .BLOCK, .BLOCK])
        XCTAssertEqual(s.chains.map(\.warnOnly), [true, false, true]) // a VPN exit always only warns
        let again = try JSONDecoder().decode(AppSettings.self, from: JSONEncoder().encode(s))
        XCTAssertEqual(again.chains, s.chains)
    }

    func testDnsServersDefaultAndRemoval() throws {
        var s = try decode(#"{"schema":4,"dnsServers":[{"id":"d1","name":"Q9","address":"tls://dns.quad9.net"},{"id":"d2","name":"CF","address":"https://cloudflare-dns.com/dns-query"},{"id":"d3","name":"bad","address":"dns.example"}],"dns":{"mode":"CUSTOM","servers":["d2"]},"chains":[{"id":"a","hops":[{"kind":"PROXY"}]},{"id":"b","hops":[{"kind":"PROXY"}],"dns":{"mode":"CUSTOM","servers":["d1","9.9.9.9","d3","zz"]}},{"id":"c","hops":[],"dns":{"mode":"AUTO"}}]}"#)
        XCTAssertEqual(s.chains[0].dns.mode, .DEFAULT) // missing = the settings' dns
        XCTAssertEqual(s.dnsAddresses(s.chains[0]), ["https://cloudflare-dns.com/dns-query"])
        XCTAssertEqual(s.dnsAddresses(s.chains[1]), ["tls://dns.quad9.net", "9.9.9.9"]) // invalid and unknown skipped
        XCTAssertEqual(s.dnsAddresses(s.chains[2]), [])
        XCTAssertEqual(s.usersOfDnsServer("d1").chains, ["Unnamed"])
        s.removeDnsServer("d2")
        XCTAssertEqual(s.dns.mode, .AUTO) // its only server went
        XCTAssertEqual(s.dnsServers.map(\.id), ["d1", "d3"])
        XCTAssertEqual(DnsServer.kind("tls://dns.google"), .DOT)
        XCTAssertEqual(DnsServer.kind("[2620:fe::fe]:53"), .TCP)
        XCTAssertNil(DnsServer.kind("dns.google"))
    }

    func testTailnetDnsMode() throws {
        let s = try decode(#"{"schema":4,"dns":{"mode":"TAILNET"},"chains":[{"id":"a","hops":[]},{"id":"b","hops":[],"dns":{"mode":"TAILNET"}},{"id":"c","hops":[],"dns":{"mode":"AUTO"}}]}"#)
        XCTAssertEqual(s.dns.mode, .TAILNET)
        XCTAssertEqual(s.dnsAddresses(s.chains[0]), ["tailnet"]) // Default = the settings' TAILNET
        XCTAssertEqual(s.dnsAddresses(s.chains[1]), ["tailnet"])
        XCTAssertEqual(s.dnsAddresses(s.chains[2]), [])
        let back = try JSONDecoder().decode(AppSettings.self, from: JSONEncoder().encode(s))
        XCTAssertEqual(back.chains[1].dns.mode, .TAILNET)
    }

    func testChainOrderSurvivesRoundTrip() throws {
        let s = try decode(#"{"schema":4,"activeChain":"b","chains":[{"id":"c","hops":[]},{"id":"a","hops":[]},{"id":"b","hops":[]}]}"#)
        let back = try JSONDecoder().decode(AppSettings.self, from: JSONEncoder().encode(s))
        XCTAssertEqual(back.chains.map(\.id), ["c", "a", "b"])
        XCTAssertEqual(back.activeChain, "b")
    }

    func testDirectLight() throws {
        var s = try decode(#"{"schema":4,"activeChain":"d","chains":[{"id":"d","hops":[]},{"id":"v","hops":[{"kind":"VPN","vpn":"mullvad:se"}]}]}"#)
        XCTAssertTrue(s.directLight) // with the tailnet off too (the tunnel then only checks the IP)
        s.activeChain = "v"
        XCTAssertFalse(s.directLight) // has a hop
        s.activeChain = "d"
        s.chains[0].dns = ChainDns(mode: .TAILNET)
        XCTAssertTrue(s.directLight) // tailnet names are answered by the light tunnel too
        s.chains[0].dns = ChainDns(mode: .CUSTOM, servers: ["1.1.1.1"])
        XCTAssertFalse(s.directLight) // custom DNS needs all traffic
        s.chains[0].dns = ChainDns()
        s.rules = [Rule(match: ["example.com"], target: Rule.BLOCK)]
        XCTAssertFalse(s.directLight)
        s.rules[0].enabled = false
        XCTAssertTrue(s.directLight)
    }

    func testTailnetPerChain() throws {
        // Chains saved before the field take the settings-wide switch; an exit node hop always has it on.
        var s = try decode(#"{"schema":4,"tailnet":{"enabled":true},"activeChain":"d","chains":[{"id":"d","hops":[]},{"id":"o","hops":[],"tailnet":false},{"id":"e","hops":[{"kind":"EXIT","exitNode":"n1"}],"tailnet":false}]}"#)
        XCTAssertEqual(s.chains.map(\.tailnet), [true, false, true])
        XCTAssertTrue(s.tailnet.enabled)
        // Switching chains mirrors the chain's value.
        var before = s
        s.activeChain = "o"
        s.reconcile(before: before)
        XCTAssertFalse(s.tailnet.enabled)
        // The switch edits the active chain only.
        before = s
        s.tailnet.enabled = true
        s.reconcile(before: before)
        XCTAssertEqual(s.chains.map(\.tailnet), [true, true, true])
        before = s
        s.activeChain = "e"
        s.reconcile(before: before)
        before = s
        s.tailnet.enabled = false // an exit node needs it: stays on
        s.reconcile(before: before)
        XCTAssertTrue(s.tailnet.enabled)
        // A site rule's chain with an exit node keeps the node running while the active chain has it off.
        before = s
        s.activeChain = "d"
        s.chains[0].tailnet = false
        s.reconcile(before: before)
        XCTAssertFalse(s.tailnet.enabled)
        before = s
        s.rules = [Rule(match: ["example.com"], target: "e")]
        s.reconcile(before: before)
        XCTAssertTrue(s.tailnet.enabled)
        XCTAssertEqual(s.chains[0].tailnet, false)
        let back = try JSONDecoder().decode(AppSettings.self, from: JSONEncoder().encode(s))
        XCTAssertEqual(back.chains.map(\.tailnet), [false, true, true])
        // Leaving the tailnet: off everywhere but where an exit node needs it.
        before = s
        s.rules = []
        s.chains[1].tailnet = true
        s.tailnetOffEverywhere()
        s.reconcile(before: before)
        XCTAssertEqual(s.chains.map(\.tailnet), [false, false, true])
        XCTAssertFalse(s.tailnet.enabled)
    }
}

final class ImportsTests: XCTestCase {
    let wg = """
    [Interface]
    PrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=
    Address = 10.64.0.2/32
    DNS = 10.64.0.1

    [Peer]
    PublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=
    AllowedIPs = 0.0.0.0/0
    Endpoint = nl-ams-wg-001.relays.mullvad.net:51820
    """

    func testClassify() {
        guard case .wireguard(_, let name) = Importer.classify(wg) else { return XCTFail("wg") }
        XCTAssertEqual(name, "nl-ams-wg-001")
        if case .wireguard(_, let n) = Importer.classify(wg, name: "home") { XCTAssertEqual(n, "home") } else { XCTFail() }
        guard case .proxies(_, let n) = Importer.classify("1.2.3.4:8080:u:p\n5.6.7.8:9090:u2:p2") else { return XCTFail("proxies") }
        XCTAssertEqual(n, 2)
        XCTAssertEqual(Importer.classify("resproxy-backup-v1:abc"), .backup("resproxy-backup-v1:abc"))
        XCTAssertEqual(Importer.classify("hello there"), .unknown)
        XCTAssertEqual(Importer.classify("https://example.com/x"), .unknown)
        XCTAssertEqual(Importer.classify("WIFI:S:home;T:WPA;P:secret;;"), .unknown)
        XCTAssertEqual(Importer.classify("  "), .unknown)
        XCTAssertEqual(Importer.classify("resproxy://chain?d=!!!"), .unknown)
    }

    func testShareLinkRoundTrip() {
        var s = AppSettings()
        let p = VpnProfile(id: "p1", name: "Home WG", config: wg)
        s.dnsServers = [DnsServer(id: "d1", name: "Quad9", address: "https://dns.quad9.net/dns-query")]
        var c = Chain(id: "c1", name: "Work", hops: [.vpn("wg:p1"), .proxy(.IPROYAL, .ISP, proxyId: "x9")])
        c.dns = ChainDns(mode: .CUSTOM, servers: ["d1", "1.1.1.1"])
        s.chains = [c]
        let share = s.shareChain(c, profile: p)
        XCTAssertEqual(share.chain.hops[1].proxyId, "")
        XCTAssertEqual(share.chain.dns.servers, ["https://dns.quad9.net/dns-query", "1.1.1.1"])
        XCTAssertNotNil(share.chain.badIpAction)
        let link = share.link
        XCTAssertTrue(link.hasPrefix(ChainShare.prefix))
        let payload = link.dropFirst(ChainShare.prefix.count)
        XCTAssertFalse(payload.contains("+") || payload.contains("/") || payload.contains("="))
        XCTAssertEqual(ChainShare.parse(link), share)
        XCTAssertEqual(ChainShare.parse(link + "&x=1"), share)
        guard case .chain(let got) = Importer.classify(link) else { return XCTFail("chain") }
        XCTAssertEqual(got.vpnProfile?.config, wg)
        // Without the profile only the hop's reference travels.
        XCTAssertNil(s.shareChain(c).vpnProfile)
        XCTAssertNil(s.shareChain(Chain(name: "x", hops: [.vpn("mullvad:se")]), profile: p).vpnProfile)

        // Importing: new id, free name, profile added once, DNS back to the saved server.
        var r = AppSettings()
        r.dnsServers = s.dnsServers
        r.chains = [Chain(id: "z", name: "Work", hops: [])]
        let (id, profiles) = r.importChain(got, profiles: [])
        XCTAssertNotEqual(id, "c1")
        let imported = r.chains.first { $0.id == id }!
        XCTAssertEqual(imported.name, "Work 2")
        XCTAssertEqual(profiles.count, 1)
        XCTAssertNotEqual(profiles[0].id, "p1")
        XCTAssertEqual(imported.hops[0].vpn, "wg:" + profiles[0].id)
        XCTAssertEqual(imported.dns.servers, ["d1", "1.1.1.1"])
        // The same config again: reuses the profile.
        let (id2, profiles2) = r.importChain(got, profiles: profiles)
        XCTAssertEqual(profiles2.count, 1)
        XCTAssertEqual(r.chains.first { $0.id == id2 }!.name, "Work 3")
        XCTAssertEqual(r.chains.first { $0.id == id2 }!.hops[0].vpn, "wg:" + profiles[0].id)
    }

    // MARK: reliability review (docs/reliability-review-9881a9d.md)

    /// Two residential chains in different places, A active.
    private func twoPlaces() -> AppSettings {
        var s = AppSettings()
        s.chains = [Chain(id: "a", name: "A", hops: [.proxy(.IPROYAL, location: Location(country: "us"))]),
                    Chain(id: "b", name: "B", hops: [.proxy(.IPROYAL, location: Location(country: "de"))])]
        s.activeChain = "a"
        s.reconcile(before: AppSettings())
        return s
    }

    private func switched(_ s: AppSettings, to id: String) -> AppSettings {
        var n = s
        n.activeChain = id
        n.reconcile(before: s)
        return n
    }

    /// R1: a chain switch never carries the old place's session id to the new place.
    func testChainSwitchRestoresThePlacesSession() {
        var a = twoPlaces().withSession("sessA")
        XCTAssertEqual(a.sessionKey, "IPROYAL|us||")
        // B has no session yet: none (the tunnel makes one), not A's.
        var b = switched(a, to: "b")
        XCTAssertEqual(b.sessionKey, "IPROYAL|de||")
        XCTAssertEqual(b.sessionId, "")
        b = b.withSession("sessB")
        XCTAssertEqual(b.sessions["IPROYAL|de||"]?.id, "sessB")
        XCTAssertEqual(b.sessions["IPROYAL|us||"]?.id, "sessA", "A's session is still remembered for A")
        // Back to A: its own session.
        a = switched(b, to: "a")
        XCTAssertEqual(a.sessionId, "sessA")
        // B again: its own.
        XCTAssertEqual(switched(a, to: "b").sessionId, "sessB")
        // An expired session for the new place isn't used.
        var old = a
        old.sessions["IPROYAL|de||"] = SavedSession(id: "stale", createdAt: 0, lifetimeMinutes: 1)
        XCTAssertEqual(switched(old, to: "b").sessionId, "")
    }

    /// R1: a save that doesn't change the place keeps the session (also one just made by New IP).
    func testSameplaceSaveKeepsTheSession() {
        let a = twoPlaces().withSession("sessA")
        var n = a
        n.connection.sticky.toggle(); n.connection.sticky.toggle(); n.recheckOnConnect.toggle()
        n.reconcile(before: a)
        XCTAssertEqual(n.sessionId, "sessA")
        var r = a.withSession("fresh")
        r.reconcile(before: a)
        XCTAssertEqual(r.sessionId, "fresh")
        // An ISP chain and back: the residential place's session returns.
        var s = a
        s.chains.append(Chain(id: "i", name: "ISP", hops: [.proxy(.IPROYAL, .ISP, proxyId: "p1")]))
        s.reconcile(before: a)
        let isp = switched(s, to: "i")
        XCTAssertEqual(switched(isp, to: "a").sessionId, "sessA")
    }

    /// R2: sessions for several rule-chain places are made in one go; none replaces the active one or another's.
    func testPlaceSessionsKeepsEveryPlace() {
        var s = twoPlaces().withSession("sessA", now: 1_000)
        var made = 0
        let ids = s.placeSessions(["IPROYAL|de||": 60, "GEONODE|fr||": 60], now: 1_000) { made += 1; return "new\(made)" }
        XCTAssertEqual(made, 2)
        XCTAssertEqual(Set(ids.values).count, 2)
        XCTAssertEqual(s.sessionId, "sessA")
        XCTAssertEqual(s.sessions["IPROYAL|us||"]?.id, "sessA")
        XCTAssertEqual(s.sessions["IPROYAL|de||"]?.id, ids["IPROYAL|de||"])
        XCTAssertEqual(s.sessions["GEONODE|fr||"]?.id, ids["GEONODE|fr||"])
        // Again: the same ids, nothing made, nothing changed.
        let before = s
        let again = s.placeSessions(["IPROYAL|de||": 60, "GEONODE|fr||": 60], now: 2_000) { made += 1; return "x" }
        XCTAssertEqual(again, ids)
        XCTAssertEqual(made, 2)
        XCTAssertEqual(s, before)
        // An expired place gets a new one.
        let later = s.placeSessions(["IPROYAL|de||": 60], now: 1_000 + 61 * 60_000) { "renewed" }
        XCTAssertEqual(later["IPROYAL|de||"], "renewed")
    }

    /// A rule chain's dead exit renews its own place's session, never the active chain's.
    func testRenewPlaceSession() {
        var s = twoPlaces().withSession("sessA", now: 1_000)
        XCTAssertFalse(s.renewPlaceSession("IPROYAL|us||", lifetime: 60, now: 2_000) { "x" })
        XCTAssertEqual(s.sessionId, "sessA")
        XCTAssertEqual(s.sessions["IPROYAL|us||"]?.id, "sessA")
        XCTAssertTrue(s.renewPlaceSession("IPROYAL|de||", lifetime: 60, now: 2_000) { "new" })
        XCTAssertEqual(s.sessions["IPROYAL|de||"]?.id, "new")
        XCTAssertEqual(s.sessionId, "sessA")
    }

    /// R6: a duplicate keeps its source's own tailnet setting, whatever the global mirror says.
    func testDuplicateKeepsTheTailnetSetting() {
        var s = twoPlaces()
        s.chains[0].tailnet = true
        s.chains[1].tailnet = false
        s.reconcile(before: twoPlaces())
        XCTAssertTrue(s.tailnet.enabled, "the active chain's")
        let before = s
        let c = s.chainCopy(of: "b")
        XCTAssertEqual(c.name, "B copy")
        s.chains.append(c)
        s.activeChain = c.id
        s.reconcile(before: before)
        XCTAssertEqual(s.chain.tailnet, false)
        XCTAssertFalse(s.chain.usesTailnet)
        XCTAssertFalse(s.tailnet.enabled)
        // A copy of an exit-node chain still has the tailnet on.
        var e = s
        e.chains.append(Chain(id: "e", name: "Exit", hops: [.exit("n1", name: "nas")], tailnet: false))
        e.reconcile(before: s)
        XCTAssertTrue(e.chainCopy(of: "e").usesTailnet)
    }
}
