import Foundation
import XCTest
@testable import ResProxyCore

final class TailnetTests: XCTestCase {
    func testInRange() {
        for h in ["100.64.0.1", "100.107.33.73", "100.127.255.255", "fd7a:115c:a1e0::1", "[fd7a:115c:a1e0:ab12::5]"] {
            XCTAssertTrue(Tailnet.inRange(h), h)
        }
        for h in ["100.63.255.255", "100.128.0.1", "198.19.0.5", "10.0.0.1", "fd7a:115c:a1e1::1", "::ffff:100.64.0.1",
                  "nas", "nas.tail1234.ts.net", "", "100.64.0", "100.64.0.256"] {
            XCTAssertFalse(Tailnet.inRange(h), h)
        }
    }

    func testHostname() {
        XCTAssertEqual(Tailnet.defaultHostname(model: "iPhone"), "resproxy-iphone")
        XCTAssertEqual(Tailnet.defaultHostname(model: "iPad"), "resproxy-ipad")
        XCTAssertEqual(Tailnet.defaultHostname(model: ""), "resproxy-iphone")
        XCTAssertEqual(Tailnet.hostname("", model: "iPhone"), "resproxy-iphone")
        XCTAssertEqual(Tailnet.hostname("  My Phone! ", model: "iPhone"), "my-phone")
        XCTAssertEqual(Tailnet.hostname("---", model: "iPad"), "resproxy-ipad")
        XCTAssertEqual(Tailnet.hostname(String(repeating: "a", count: 80), model: "iPhone").count, 63)
    }

    func testAuthKey() {
        XCTAssertTrue(Tailnet.validAuthKey(" tskey-auth-kABC123CNTRL-xyz\n"))
        XCTAssertFalse(Tailnet.validAuthKey(""))
        XCTAssertFalse(Tailnet.validAuthKey("tskey-"))
        XCTAssertFalse(Tailnet.validAuthKey("auth-kABC123CNTRL-xyz"))
        XCTAssertFalse(Tailnet.validAuthKey("tskey-auth-abc def"))
    }

    func status() throws -> TailnetStatus {
        // Shaped like the Go bridge's tailnetStatus answer, with an unknown field and a null list.
        let json = """
        {"running":true,"state":"Running","ips":["fd7a:115c:a1e0::1","100.107.33.73"],
         "dnsName":"resproxy-iphone.tail1234.ts.net.","magicDnsSuffix":"tail1234.ts.net.","keyExpiry":1000,
         "peers":[{"hostname":"MacBook","dnsName":"macbook-pro.tail1234.ts.net.","ips":["100.64.25.74"],"online":true},
                  {"hostname":"nas","dnsName":"","ips":null,"online":false},
                  {"hostname":"dup","dnsName":"MacBook-Pro.tail1234.ts.net."}],
         "up":5,"extra":{"a":1}}
        """
        return try JSONDecoder().decode(TailnetStatus.self, from: Data(json.utf8))
    }

    func testStatusDecoding() throws {
        let st = try status()
        XCTAssertTrue(st.running)
        XCTAssertFalse(st.needsLogin)
        XCTAssertEqual(st.shortName, "resproxy-iphone")
        XCTAssertEqual(st.ipv4, "100.107.33.73")
        XCTAssertEqual(st.peers.count, 3)
        XCTAssertEqual(st.peers[0].shortName, "macbook-pro")
        XCTAssertEqual(st.peers[1].shortName, "nas")
        XCTAssertEqual(st.peers[1].ips, [])
        XCTAssertNil(st.peers[1].ipv4)
        var login = TailnetStatus(); login.state = "NeedsMachineAuth"
        XCTAssertTrue(login.needsLogin)
        XCTAssertEqual(try JSONDecoder().decode(TailnetStatus.self, from: Data("{}".utf8)), TailnetStatus())
    }

    func testMatchDomains() throws {
        XCTAssertEqual(Tailnet.matchDomains(nil), [])
        XCTAssertEqual(Tailnet.matchDomains(try status()), ["tail1234.ts.net", "macbook-pro", "nas", "resproxy-iphone"])
    }

    func testExpiryDays() {
        var st = TailnetStatus()
        XCTAssertNil(Tailnet.expiryDays(st, now: 0))
        st.keyExpiry = 10 * 86_400_000 + 5
        XCTAssertEqual(Tailnet.expiryDays(st, now: 0), 10)
        XCTAssertEqual(Tailnet.expiryDays(st, now: 11 * 86_400_000), -1)
    }

    func testInfoRoundTrip() throws {
        let info = TailnetInfo(enabled: true, running: true, status: try status(), error: "x")
        XCTAssertEqual(try JSONDecoder().decode(TailnetInfo.self, from: JSONEncoder().encode(info)), info)
    }

    func testSettingsRoundTrip() throws {
        var s = AppSettings()
        let before = s
        s.tailnet.enabled = true // a save puts it into the active chain
        s.reconcile(before: before)
        s.tailnet.hostname = "phone"
        s.tailnet.controlUrl = "http://10.0.0.2:9911"
        s.tailnet.loopbackPorts = [22, 8080]
        XCTAssertEqual(try JSONDecoder().decode(AppSettings.self, from: JSONEncoder().encode(s)).tailnet, s.tailnet)
    }

    func testFakeIpSlices() {
        XCTAssertEqual(FakeIp.slices.map(\.0), ["198.19.0.0", "198.19.64.0", "198.19.128.0", "198.19.192.0"])
        XCTAssertEqual(FakeIp.next(after: nil), 0)
        XCTAssertEqual(FakeIp.next(after: 0), 1)
        XCTAssertEqual(FakeIp.next(after: 3), 0)
        XCTAssertTrue(FakeIp.contains(0, "198.19.63.255"))
        XCTAssertFalse(FakeIp.contains(0, "198.19.64.0"))
        XCTAssertTrue(FakeIp.contains(3, "198.19.200.1"))
        XCTAssertFalse(FakeIp.contains(1, "100.64.64.1"))
        // Every slice holds the cache, and none overlaps Tailscale's range.
        XCTAssertLessThan(FakeIp.cacheSize, 16_382)
        for (net, _) in FakeIp.slices { XCTAssertFalse(Tailnet.inRange(net)) }
    }

    func testCidr() {
        XCTAssertEqual(Cidr("192.168.1.7/24")?.description, "192.168.1.0/24")
        XCTAssertEqual(Cidr("192.168.1.0/24")?.netmask, "255.255.255.0")
        XCTAssertEqual(Cidr("10.1.2.3/12")?.netmask, "255.240.0.0")
        XCTAssertEqual(Cidr("fd00:1::5/64")?.description, "fd00:1::/64")
        XCTAssertEqual(Cidr("1.2.3.4")?.bits, 32)
        XCTAssertNil(Cidr("nas/24"))
        XCTAssertNil(Cidr("10.0.0.0/33"))
        XCTAssertTrue(Cidr("192.168.0.0/16")!.contains(Cidr("192.168.1.0/24")!))
        XCTAssertFalse(Cidr("192.168.1.0/24")!.contains(Cidr("192.168.0.0/16")!))
        XCTAssertFalse(Cidr("10.0.0.0/8")!.overlaps(Cidr("fd00::/8")!))
    }

    func testRoutesOffLocal() {
        let routes = ["192.168.1.0/24", "192.168.8.0/24", "10.0.0.0/8", "fd00:1::/64"]
        // Away from home (cellular: no local network): every route stays.
        XCTAssertEqual(Tailnet.routesOffLocal(routes, local: []), routes)
        // At home on 192.168.1.0/24: that route goes, the others stay.
        XCTAssertEqual(Tailnet.routesOffLocal(routes, local: ["192.168.1.0/24"]), ["192.168.8.0/24", "10.0.0.0/8", "fd00:1::/64"])
        // A local network inside a broader route: the rest of the route stays routed.
        let r = Tailnet.routesOffLocal(["10.0.0.0/8"], local: ["10.1.2.0/24"]).compactMap(Cidr.init)
        XCTAssertFalse(r.contains { $0.overlaps(Cidr("10.1.2.0/24")!) })
        XCTAssertTrue(r.contains { $0.contains(Cidr("10.1.3.0/24")!) })
        // A local network wider than the route keeps it (audit K3: a hotspot on 10.0.0.0/8 must not take a 10.1.0.0/16
        // route's addresses away from the tailnet); IPv6 likewise.
        XCTAssertEqual(Tailnet.routesOffLocal(["192.168.1.0/24", "fd00:1::/64"], local: ["192.168.0.0/16", "fd00:1::/48"]),
                       ["192.168.1.0/24", "fd00:1::/64"])
        XCTAssertEqual(Tailnet.routesOffLocal(["10.1.0.0/16"], local: ["10.0.0.0/8"]), ["10.1.0.0/16"])
        XCTAssertEqual(Tailnet.routesOffLocal(["192.168.50.0/24", "10.1.0.0/16"], local: ["10.0.0.0/8"]), ["192.168.50.0/24", "10.1.0.0/16"])
        XCTAssertEqual(Tailnet.routesOffLocal(["192.168.0.0/23"], local: ["192.168.1.0/24"]), ["192.168.0.0/24"])
    }

    func testMullvadPeer() throws {
        let p = try JSONDecoder().decode(TailnetPeer.self, from: Data(#"{"hostname":"se-sto-wg-001","mullvad":true}"#.utf8))
        XCTAssertTrue(p.mullvad)
        XCTAssertFalse(try JSONDecoder().decode(TailnetPeer.self, from: Data(#"{"hostname":"nas"}"#.utf8)).mullvad)
    }

    func testExcludingCarvesRoutes() {
        let lan = ["10.0.0.0/8", "192.168.0.0/16", "fd00::/8"]
        XCTAssertEqual(Tailnet.excluding(lan, routes: []).map(\.description), lan)
        let ex = Tailnet.excluding(lan, routes: ["192.168.1.0/24", "10.0.0.0/8", "fd00:1::/64", "8.8.8.0/24"])
        let s = ex.map(\.description)
        XCTAssertFalse(s.contains("10.0.0.0/8"))
        XCTAssertTrue(ex.filter(\.isV4).allSatisfy { !$0.overlaps(Cidr("192.168.1.0/24")!) && !$0.overlaps(Cidr("10.0.0.0/8")!) })
        XCTAssertTrue(ex.contains { $0.contains(Cidr("192.168.2.0/24")!) })
        XCTAssertTrue(ex.contains { $0.contains(Cidr("192.168.0.0/24")!) })
        XCTAssertEqual(ex.filter(\.isV4).count, 8) // 192.168/16 minus a /24 = 8 prefixes
        XCTAssertFalse(ex.contains { $0.overlaps(Cidr("fd00:1::/64")!) })
        XCTAssertTrue(ex.contains { $0.contains(Cidr("fd00:2::/64")!) })
        // Total size is kept: 2^16 - 2^8 addresses left in 192.168/16.
        let v4 = ex.filter(\.isV4).map { 1 << (32 - $0.bits) }.reduce(0, +)
        XCTAssertEqual(v4, (1 << 16) - (1 << 8))
    }

    func testStatusRoutes() throws {
        let st = try JSONDecoder().decode(TailnetStatus.self, from: Data(#"{"routes":["192.168.1.0/24"],"peers":[{"dnsName":"pi.t.ts.net","routes":["192.168.1.0/24"]},{"dnsName":"x"}]}"#.utf8))
        XCTAssertEqual(st.routes, ["192.168.1.0/24"])
        XCTAssertEqual(st.peers[0].routes, ["192.168.1.0/24"])
        XCTAssertEqual(st.peers[1].routes, [])
        XCTAssertTrue(AppSettings().tailnet.acceptRoutes)
        XCTAssertFalse(try JSONDecoder().decode(TailnetSettings.self, from: Data(#"{"acceptRoutes":false}"#.utf8)).acceptRoutes)
        XCTAssertTrue(try JSONDecoder().decode(TailnetSettings.self, from: Data("{}".utf8)).acceptRoutes)
    }
}

final class ExitGroupTests: XCTestCase {
    func testMullvadGrouping() {
        func n(_ id: String, _ country: String, _ cc: String, _ city: String, prio: Int, online: Bool = true) -> TailnetExitNode {
            var x = TailnetExitNode(id: id, name: id, online: online, mullvad: true, country: country, countryCode: cc, city: city)
            x.priority = prio
            return x
        }
        let nodes = [n("se1", "Sweden", "SE", "Gothenburg", prio: 10), n("se2", "Sweden", "SE", "Stockholm", prio: 50),
                     n("se3", "Sweden", "SE", "Stockholm", prio: 90, online: false), n("de1", "Germany", "DE", "Berlin", prio: 5),
                     TailnetExitNode(id: "nas", name: "nas")]
        let countries = ExitGroup.countries(nodes)
        XCTAssertEqual(countries.map(\.name), ["Germany", "Sweden"])
        // Best = online first, then priority: the offline 90 loses.
        XCTAssertEqual(countries[1].best?.id, "se2")
        let cities = ExitGroup.cities(countries[1].nodes)
        XCTAssertEqual(cities.map(\.name), ["Gothenburg", "Stockholm"])
        XCTAssertEqual(cities[1].nodes.map(\.id), ["se2", "se3"])
        XCTAssertEqual(ExitGroup.flag("se"), "🇸🇪")
        XCTAssertEqual(ExitGroup.flag(""), "")
    }
}
