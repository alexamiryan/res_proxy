import Foundation
import XCTest
@testable import ResProxyCore

/// shared/test-vectors/providers.json: pasted lists and provider API answers.
final class ProvidersTests: XCTestCase {
    var v: [String: Any] = [:]

    override func setUpWithError() throws {
        v = try JSONSerialization.jsonObject(with: Data(try vec("providers.json").utf8)) as! [String: Any]
    }

    func section(_ k: String) -> [String: Any] { v[k] as! [String: Any] }

    func body(_ k: String) throws -> String {
        String(data: try JSONSerialization.data(withJSONObject: section(k)["body"]!, options: [.fragmentsAllowed]), encoding: .utf8)!
    }

    /// Compares the fields the vector lists (id is random; name/country/expiresAt/remoteId only when listed).
    func assertProxies(_ got: [StaticProxy], _ want: [[String: Any]], _ name: String, file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertEqual(got.count, want.count, name, file: file, line: line)
        for (g, w) in zip(got, want) {
            XCTAssertEqual(g.type.rawValue, w["type"] as? String, name, file: file, line: line)
            XCTAssertEqual(g.host, w["host"] as? String, name, file: file, line: line)
            XCTAssertEqual(g.httpPort, w["httpPort"] as? Int, name, file: file, line: line)
            XCTAssertEqual(g.socksPort, w["socksPort"] as? Int, name, file: file, line: line)
            XCTAssertEqual(g.username, w["username"] as? String, name, file: file, line: line)
            XCTAssertEqual(g.password, w["password"] as? String, name, file: file, line: line)
            XCTAssertEqual(g.rotateUrl, w["rotateUrl"] as? String, name, file: file, line: line)
            if let x = w["name"] as? String { XCTAssertEqual(g.name, x, name, file: file, line: line) }
            if let x = w["country"] as? String { XCTAssertEqual(g.country, x, name, file: file, line: line) }
            if let x = w["remoteId"] as? String { XCTAssertEqual(g.remoteId, x, name, file: file, line: line) }
            if let x = (w["expiresAt"] as? NSNumber)?.int64Value { XCTAssertEqual(g.expiresAt, x, name, file: file, line: line) }
        }
    }

    func testPastedLists() {
        let cases = v["paste"] as! [[String: Any]]
        XCTAssertFalse(cases.isEmpty)
        for c in cases {
            let got = Providers.parseProxyList(c["text"] as! String, provider: Provider(rawValue: c["provider"] as! String)!,
                                               type: ProxyType(rawValue: c["type"] as! String)!)
            assertProxies(got, c["proxies"] as! [[String: Any]], c["name"] as! String)
        }
    }

    func testIpRoyalMe() throws {
        XCTAssertEqual(try Providers.ipRoyalTrafficLeft(try body("iproyalMe")), (section("iproyalMe")["trafficLeftBytes"] as! NSNumber).int64Value)
    }

    func testIpRoyalOrders() throws {
        let got = try Providers.ipRoyalOrders(try body("iproyalOrders"))
        XCTAssertEqual(section("iproyalOrders")["url"] as? String, Providers.ipRoyalOrdersURL)
        let want = section("iproyalOrders")["orders"] as! [[String: Any]]
        XCTAssertEqual(got.count, want.count)
        for (g, w) in zip(got, want) {
            XCTAssertEqual(g.id, w["id"] as? String)
            XCTAssertEqual(g.type.rawValue, w["type"] as? String)
            XCTAssertEqual(g.expiresAt, (w["expiresAt"] as! NSNumber).int64Value)
            XCTAssertEqual(g.hosts, w["hosts"] as? [String])
            XCTAssertEqual(g.location, w["location"] as? String)
        }
        // Expiry by host; other proxies keep theirs.
        let proxies = [StaticProxy(type: .ISP, host: "191.116.125.249"), StaticProxy(type: .ISP, host: "9.9.9.9", expiresAt: 5)]
        let applied = Providers.applyOrderExpiries(proxies, got)
        XCTAssertEqual(applied[0].expiresAt, 1776680712000)
        XCTAssertEqual(applied[1].expiresAt, 5)
        var b = Balance(provider: .IPROYAL)
        b.orders = got
        XCTAssertEqual(b.soonestExpiry(.MOBILE), 1772323200000)
    }

    func testMobileProxy() throws {
        assertProxies(try Providers.mobileProxyList(try body("mobileproxyList")),
                      section("mobileproxyList")["proxies"] as! [[String: Any]], "mobileproxy list")
        XCTAssertEqual(try Providers.mobileProxyBalance(try body("mobileproxyBalance")), section("mobileproxyBalance")["balance"] as? Double)
        let err = try body("mobileproxyError")
        XCTAssertEqual(Providers.mobileProxyError(err), section("mobileproxyError")["error"] as? String)
        XCTAssertThrowsError(try Providers.mobileProxyList(err)) { XCTAssertEqual(($0 as? UserError)?.message, "Wrong token") }
        XCTAssertNil(Providers.mobileProxyError(try body("mobileproxyBalance")))
    }

    func testExpiriesByRemoteIdWhenHostsAreShared() {
        let proxies = [StaticProxy(type: .MOBILE, host: "s1.example.com", httpPort: 1, remoteId: "1"),
                       StaticProxy(type: .MOBILE, host: "s1.example.com", httpPort: 2, remoteId: "2")]
        let orders = [ProxyOrder(id: "1", type: .MOBILE, expiresAt: 100, hosts: [], location: ""),
                      ProxyOrder(id: "2", type: .MOBILE, expiresAt: 200, hosts: [], location: "")]
        XCTAssertEqual(Providers.applyOrderExpiries(proxies, orders).map(\.expiresAt), [100, 200])
        var failed = Balance(provider: .MOBILEPROXY, fetchedAt: 5)
        failed.errors = ["down"]
        var good = Balance(provider: .MOBILEPROXY)
        good.money = 10
        XCTAssertEqual(failed.keepingLastGood(good).money, 10)
        XCTAssertEqual(failed.keepingLastGood(good).fetchedAt, 5)
    }

    func testGeonodeTrafficLeft() throws {
        let t = try Providers.geonodeTraffic(try body("geonodeUsage"))
        XCTAssertEqual(t.left, (section("geonodeUsage")["leftBytes"] as! NSNumber).int64Value)
        XCTAssertEqual(t.total, (section("geonodeUsage")["totalBytes"] as! NSNumber).int64Value)
        XCTAssertEqual(try Providers.geonodeTraffic(#"{"data":{"bandwidth":{"data":{"default":2000000000,"totalBandwidthInGB":1}}}}"#).left, 0)
        XCTAssertThrowsError(try Providers.geonodeTraffic(#"{"data":{"bandwidth":{"data":{"default":2000000000}}}}"#))
    }

    func testRefreshKeepsHandAddedAndSelection() {
        let hand = StaticProxy(id: "h1", type: .MOBILE, host: "10.0.0.1", httpPort: 1, username: "u")
        let old = StaticProxy(id: "r1", type: .MOBILE, host: "old", httpPort: 2, username: "u", remoteId: "123")
        let gone = StaticProxy(id: "r2", type: .MOBILE, host: "gone", httpPort: 3, username: "u", remoteId: "999")
        let remote = [StaticProxy(type: .MOBILE, host: "new", httpPort: 5000, username: "u", remoteId: "123"),
                      StaticProxy(type: .MOBILE, host: "added", httpPort: 6000, username: "u", remoteId: "124")]
        let merged = Providers.mergeRemote([hand, old, gone], remote: remote, type: .MOBILE)
        XCTAssertEqual(Array(merged.map(\.id).prefix(2)), ["h1", "r1"])
        XCTAssertEqual(merged.map(\.host), ["10.0.0.1", "new", "added"])
    }

    func testRotateLink() {
        XCTAssertEqual(Providers.rotateRequest(StaticProxy(type: .MOBILE, rotateUrl: "https://changeip.mobileproxy.space/?proxy_key=k"))?.url,
                       "https://changeip.mobileproxy.space/?proxy_key=k&format=json")
        XCTAssertEqual(Providers.rotateRequest(StaticProxy(type: .MOBILE, rotateUrl: "https://x.example/rotate"))?.url, "https://x.example/rotate")
        XCTAssertNil(Providers.rotateRequest(StaticProxy(type: .MOBILE)))
    }

    func testAlertsOncePerCrossing() {
        let now: Int64 = 1_800_000_000_000
        var s = AppSettings()
        s.lowTrafficMb = 1024
        s.lowDays = 3
        let a = Account(provider: .IPROYAL, proxies: [StaticProxy(id: "p1", type: .ISP, host: "1.1.1.1", expiresAt: now + 86_400_000),
                                                      StaticProxy(id: "p2", type: .ISP, host: "2.2.2.2", expiresAt: now + 30 * 86_400_000)])
        var b = Balance(provider: .IPROYAL)
        b.trafficLeftBytes = 500_000_000
        let due = Providers.dueAlerts(settings: s, accounts: [a], balances: ["IPROYAL": b], now: now)
        XCTAssertEqual(Set(due.map(\.key)), ["IPROYAL|traffic", "IPROYAL|proxy|p1"])
        let first = Providers.alertsToSend(due, fired: [])
        XCTAssertEqual(first.send.count, 2)
        XCTAssertTrue(Providers.alertsToSend(due, fired: first.fired).send.isEmpty)
        // Traffic recovers (re-armed), then runs low again: notified again.
        let recovered = Providers.alertsToSend(due.filter { $0.key != "IPROYAL|traffic" }, fired: first.fired)
        XCTAssertEqual(Providers.alertsToSend(due, fired: recovered.fired).send.map(\.key), ["IPROYAL|traffic"])
        s.balanceAlerts = false
        XCTAssertTrue(Providers.dueAlerts(settings: s, accounts: [a], balances: ["IPROYAL": b], now: now).isEmpty)
    }

    /// 5% of the traffic bought and the user's MB limit: one alert at a time, for the lowest limit crossed.
    func testFivePercentAlert() {
        func keys(_ left: Int64, _ total: Int64?) -> [String] {
            var b = Balance(provider: .GEONODE, fetchedAt: 1)
            b.trafficLeftBytes = left * 1_000_000
            b.trafficTotalBytes = total.map { $0 * 1_000_000_000 }
            return Providers.dueAlerts(settings: AppSettings(), accounts: [Account(provider: .GEONODE, username: "u", password: "p")],
                                       balances: ["GEONODE": b], now: 0).map(\.key)
        }
        XCTAssertEqual(keys(3000, 60), [])
        XCTAssertEqual(keys(2999, 60), ["GEONODE|traffic5"])
        XCTAssertEqual(keys(521, 60), ["GEONODE|traffic"])
        // A small plan: the MB limit comes first, then 5%.
        XCTAssertEqual(keys(900, 10), ["GEONODE|traffic"])
        XCTAssertEqual(keys(400, 10), ["GEONODE|traffic5"])
        XCTAssertEqual(keys(2999, nil), [])
    }

    /// Proxies of one order expire together: one alert, not one each.
    func testProxiesOfOneOrderAlertOnce() {
        let now: Int64 = 1_800_000_000_000, day: Int64 = 86_400_000
        var a = Account(provider: .IPROYAL, username: "", password: "")
        a.proxies = (1...5).map { StaticProxy(type: .ISP, host: "h\($0)", expiresAt: now + 5 * day - 1) }
            + [StaticProxy(type: .ISP, host: "later", expiresAt: now + 5 * day)]
        let due = Providers.dueAlerts(settings: AppSettings(), accounts: [a], balances: [:], now: now)
        XCTAssertEqual(due.count, 1)
        XCTAssertTrue(due[0].body.contains("5 of your proxies"))
    }

    func testExpiryHint() {
        var a = Account(provider: .IPROYAL, username: "", password: "")
        XCTAssertNotNil(Providers.expiryHint(a, expiresAt: 0))
        XCTAssertNil(Providers.expiryHint(a, expiresAt: 5))
        a.apiToken2 = "t"
        XCTAssertNil(Providers.expiryHint(a, expiresAt: 0))
        XCTAssertNil(Providers.expiryHint(Account(provider: .GEONODE, username: "", password: ""), expiresAt: 0))
    }

    func testDates() {
        XCTAssertEqual(Providers.parseDate("2026-04-20 10:25:12", utcOffsetSeconds: 0), 1776680712000)
        XCTAssertEqual(Providers.parseDate("2025-12-31 23:59:59", utcOffsetSeconds: 3 * 3600), 1767214799000)
        XCTAssertEqual(Providers.parseDate("", utcOffsetSeconds: 0), 0)
    }

    /// ISP / mobile lists, API tokens and the new settings survive a backup.
    func testBackupKeepsProxiesAndNewSettings() throws {
        var acc = Account(provider: .IPROYAL, username: "u", password: "p", apiToken: "t1", apiToken2: "t2")
        acc.proxies = [
            StaticProxy(id: "i1", type: .ISP, name: "Pixel 8", host: "1.2.3.4", httpPort: 12323, socksPort: 12324, username: "a", password: "b", expiresAt: 5),
            StaticProxy(id: "m1", type: .MOBILE, host: "m.example", httpPort: 7001, rotateUrl: "https://x/rot", remoteId: "9"),
        ]
        var p = BackupPayload()
        p.createdAt = 1
        let before = p.settings
        p.settings.proxyType = .ISP
        p.settings.proxyId = "i1"
        p.settings.keepIp = [.ISP, .MOBILE]
        p.settings.balanceAlerts = false
        p.settings.lowTrafficMb = 300
        p.settings.lowDays = 7
        p.settings.reconcile(before: before) // as a save does: the active chain takes the proxy
        p.accounts = [acc, Account(provider: .MOBILEPROXY, apiToken: "mps")]
        let back = try Backup.open(try Backup.seal(p, passphrase: "pw"), passphrase: "pw")
        XCTAssertEqual(back, p)
        XCTAssertEqual(back.accounts.first?.proxies.map { x in x.name }, ["Pixel 8", ""])
    }
}
