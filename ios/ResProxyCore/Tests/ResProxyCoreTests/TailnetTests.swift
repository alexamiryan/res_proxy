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
        s.tailnet.enabled = true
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
}
