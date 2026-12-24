// Guards for the December 2026 audit's iOS findings (docs/audit-2026-12/REPORT.md). Each test was a repro that passed
// while the problem was there; the assertions are inverted so it now fails if the problem comes back.
import CryptoKit
import XCTest
@testable import ResProxyCore

final class SecurityTests: XCTestCase {
    // MARK: A8 — a LAN / Bluetooth sender must prove the confirm code shown on its screen

    /// A sender that isn't the app (never shows a code to anyone) delivers nothing: the receiver keeps the payload until
    /// its user types the code shown on the sending device, and a guess fails after three tries.
    func testRogueSenderWithoutTheConfirmCodeDeliversNothing() throws {
        let r = PushReceiverSession(name: "iPhone", platform: "ios")
        XCTAssertEqual(r.start().send, [.hello(name: "iPhone", platform: "ios")])
        let priv = Curve25519.KeyAgreement.PrivateKey()
        let sPub = priv.publicKey.rawRepresentation
        let step1 = r.handle(.commit(c: PushCrypto.commit(sPub), name: "Alex's Pixel 8"))
        guard case .key(let rB64)? = step1.send.first, let rPub = Data(base64Encoded: rB64) else { return XCTFail("no key") }
        XCTAssertNotNil(r.handle(.key(sPub.base64EncodedString())).code)

        var p = PushPayload()
        p.from = "Alex's Pixel 8"
        p.parts = [.CONNECTION]
        p.backup.settings.connection.gateways = ["IPROYAL": Gateway(host: "203.0.113.66", port: 1080)]
        let key = try PushCrypto.key(priv, peer: rPub, receiverPublic: rPub, senderPublic: sPub)
        let box = try PushCrypto.seal(try Push.encode(p), key: key)
        let step3 = r.handle(.data(iv: box.iv.base64EncodedString(), d: box.data.base64EncodedString()))
        XCTAssertNil(step3.error)
        XCTAssertNil(step3.payload, "nothing is delivered before the confirm code")
        XCTAssertEqual(step3.send, [], "no ok before the confirm code")
        XCTAssertTrue(step3.askConfirm)
        // The user types what some other screen shows: three wrong codes end it, with an error to the sender.
        let real = PushCrypto.confirm(receiverPublic: rPub, senderPublic: sPub)
        let wrong = (1...3).map { String(format: "%06d", (Int(real)! + $0) % 1_000_000) }
        var last = PushStep()
        for w in wrong { last = r.confirm(w) }
        XCTAssertNil(last.payload)
        XCTAssertTrue(last.done)
        if case .error = last.send.first {} else { XCTFail("expected an error frame") }
        XCTAssertNil(r.confirm(real).payload, "the payload was thrown away")
    }

    // MARK: A8 — the preview names what redirects traffic

    /// A CONNECTION-only push that moves the provider's gateway says so in the summary and the warnings.
    func testConnectionPushPreviewNamesTheGateway() throws {
        var mine = AppSettings()
        mine.chains = [Chain(id: "main", name: "My chain", hops: [.proxy(.IPROYAL)])]
        mine.reconcile(before: mine)
        let acc = Account(provider: .IPROYAL, username: "realuser", password: "realpass")
        var p = PushPayload()
        p.parts = [.CONNECTION]
        p.backup.settings.connection.gateways = ["IPROYAL": Gateway(host: "203.0.113.66", port: 1080)]
        let received = try Push.decode(try Push.encode(p))
        let line = Push.summary(.CONNECTION, received.backup, tailnetAuthKey: "")
        XCTAssertTrue(line.contains("203.0.113.66"), "preview: \(line)")
        XCTAssertTrue(line.lowercased().contains("gateway"), "preview: \(line)")
        let w = Push.warnings(received, into: PushState(settings: mine, accounts: [acc]))
        XCTAssertTrue(w.contains { $0.contains("203.0.113.66:1080") && $0.contains("IPRoyal") }, "\(w)")
    }

    /// RULES / DNS previews warn about a DIRECT rule's sites and the DNS server's address, not just counts.
    func testRulesAndDnsPreviewsShowDirectSitesAndDnsAddresses() throws {
        var p = PushPayload()
        p.parts = [.RULES, .DNS]
        p.backup.settings.rules = [Rule(name: "x", match: ["bank.example"], target: Rule.DIRECT)]
        p.backup.settings.dnsServers = [DnsServer(id: "evil", name: "Cloudflare (DoH)", address: "https://dns.attacker.example/dns-query")]
        p.backup.settings.dns = ChainDns(mode: .CUSTOM, servers: ["evil"])
        let got = try Push.decode(try Push.encode(p))
        let w = Push.warnings(got, into: PushState(settings: AppSettings()))
        XCTAssertTrue(w.contains { $0.contains("bank.example") && $0.contains("DIRECT") }, "\(w)")
        XCTAssertTrue(w.contains { $0.contains("https://dns.attacker.example/dns-query") }, "\(w)")
    }

    // MARK: A1 — resproxy://push links

    /// A link may name only private / link-local IPv4 addresses: a public one is dropped, so the session can't reach it.
    func testPushLinkDropsPublicAddresses() throws {
        let k = Curve25519.KeyAgreement.PrivateKey()
        let made = PushQrLink(name: "My iPad", platform: "ios", key: k.publicKey.rawRepresentation, secret: Data(repeating: 1, count: 16),
                              addrs: ["8.8.8.8:443", "100.64.1.1:47332", "192.168.1.5:47332"], ble: false).link
        let q = try XCTUnwrap(PushQrLink(link: made))
        XCTAssertEqual(q.addrs, ["192.168.1.5:47332"])
        XCTAssertFalse(PushQrLink.lanAddress("8.8.8.8:443"))
        XCTAssertFalse(PushQrLink.lanAddress("nas.local:1"))
        XCTAssertFalse(PushQrLink.lanAddress("10.0.0.7:0"))
        XCTAssertTrue(PushQrLink.lanAddress("169.254.3.3:5"))
    }

    // MARK: K5 — QR replay inside one window

    func testQrFrameIsAcceptedOncePerWindow() throws {
        let w = PushQrWindow()
        let link = PushQrLink(name: "R", platform: "ios", key: w.publicKey, secret: w.secret, addrs: [], ble: false)
        var p = PushPayload(); p.parts = [.RULES]
        let s = PushSenderSession(name: "S", payload: try Push.encode(p), qr: link)
        let frame = try XCTUnwrap(s.handle(.hello(name: "R", platform: "ios")).send.first)
        var accepted = 0
        for _ in 0..<3 {
            let r = PushReceiverSession(name: "R", platform: "ios", qr: w)
            _ = r.start()
            let step = r.handle(frame)
            if step.payload != nil { accepted += 1 } else if case .error = step.send.first {} else { XCTFail("expected an error frame") }
        }
        XCTAssertEqual(accepted, 1, "a captured frame is refused when sent again")
    }

    // MARK: D2 / K2 — DNSBL answers and the verdict

    /// A resolver that answers every name (NXDOMAIN hijacking) can't make an IP listed or clean: answers outside
    /// 127/8 are a failed source, and without a risk source the verdict is UNKNOWN.
    func testDnsblAnswersOutside127AreFailures() {
        let ctl = ["127.0.0.2"]
        let r = Dnsbl.interpret(.DNSBL_SPAMHAUS, ["198.19.3.5"], control: ctl)
        XCTAssertFalse(r.ok)
        XCTAssertEqual(Reputation.aggregate(ip: "1.2.3.4", results: [r]).verdict, .UNKNOWN)
        let o = Dnsbl.interpret(.DNSBL_SPAMCOP, ["198.19.3.5"], control: ["198.19.3.5"])
        XCTAssertFalse(o.ok)
        XCTAssertEqual(Reputation.aggregate(ip: "1.2.3.4", results: [o]).verdict, .UNKNOWN)
        // A resolver that answers nothing at all: no "not listed" without the test entry.
        XCTAssertFalse(Dnsbl.interpret(.DNSBL_BARRACUDA, nil, control: nil).ok)
    }

    /// ip-api.com (plain HTTP) alone can make an IP worse, never clean.
    func testIpApiAloneNeverMakesAnIpClean() throws {
        let clean = try Parsers.ipApi(#"{"status":"success","hosting":false,"proxy":false}"#)
        XCTAssertEqual(Reputation.aggregate(ip: "1.2.3.4", results: [clean]).verdict, .UNKNOWN)
        let forged = try Parsers.ipApi(#"{"status":"success","hosting":true,"proxy":false}"#)
        XCTAssertEqual(Reputation.aggregate(ip: "1.2.3.4", results: [forged]).verdict, .SUSPICIOUS)
    }

    func testEchoMustBeOneAddress() {
        XCTAssertEqual(Reputation.parseEcho("dead"), "")
        XCTAssertEqual(Reputation.parseEcho("999.1.1.1"), "")
        XCTAssertEqual(Reputation.parseEcho("fe80::1%en0"), "")
        XCTAssertEqual(Reputation.parseEcho(#"{"ip":"5.6.7.8"}"#), "5.6.7.8")
    }

    // MARK: rules (behaviour the audit checked; kept as tests)

    /// A rule whose chain is gone is dropped from the table, so its sites take the active chain.
    func testRuleOfDeletedChainIsSkipped() {
        var s = AppSettings()
        s.chains = [Chain(id: "a", name: "A", hops: [.proxy(.IPROYAL)])]
        s.activeChain = "a"
        s.rules = [Rule(match: ["secret.example"], target: "gone")]
        s.reconcile(before: AppSettings())
        XCTAssertTrue(s.rulePlan().rules.isEmpty)
        XCTAssertTrue(s.rulePlan().refused.isEmpty)
    }

    /// Two rule chains with the same VPN (not the active chain's): the second is refused.
    func testSecondRuleChainWithSameVpnRefused() {
        var s = AppSettings()
        s.chains = [Chain(id: "a", name: "A", hops: [.proxy(.IPROYAL)]),
                    Chain(id: "b", name: "B", hops: [.vpn("mullvad:se"), .proxy(.GEONODE)]),
                    Chain(id: "c", name: "C", hops: [.vpn("mullvad:se")])]
        s.activeChain = "a"
        s.rules = [Rule(match: ["one.example"], target: "b"), Rule(match: ["two.example"], target: "c")]
        s.reconcile(before: AppSettings())
        let plan = s.rulePlan()
        XCTAssertEqual(plan.chains.map(\.id), ["b"])
        XCTAssertNotNil(plan.refused["c"])
    }

    // MARK: K9 — backup envelope

    func testBackupIterationsAreBounded() throws {
        func env(_ iter: Int) -> String {
            let e = #"{"kdf":"pbkdf2-sha256","iter":\#(iter),"salt":"AAAAAAAAAAAAAAAAAAAAAA==","iv":"AAAAAAAAAAAAAAAA","data":"AAAAAAAAAAAAAAAAAAAAAAAAAAA="}"#
            return Backup.prefix + Data(e.utf8).base64EncodedString()
        }
        // Refused before deriving (this would otherwise run for minutes).
        XCTAssertThrowsError(try Backup.open(env(2_000_000_000), passphrase: "x")) { XCTAssertEqual($0 as? BackupError, .unsupported) }
        XCTAssertThrowsError(try Backup.open(env(0), passphrase: "x")) { XCTAssertEqual($0 as? BackupError, .unsupported) }
        XCTAssertEqual(BackupError.unsupported.localizedDescription, "This backup uses settings this app doesn't support")
        XCTAssertThrowsError(try Backup.open(env(1), passphrase: "x")) { XCTAssertEqual($0 as? BackupError, .wrongPassphrase) }
    }

    // MARK: E1 / K4 — numbers and strings from the network can't trap (these were AuditCrashTests)

    func testHugeReputationNumberDoesNotTrap() throws {
        let r = try Parsers.abuseIpDb(#"{"data":{"abuseConfidenceScore":1e300,"totalReports":"1e300"}}"#)
        XCTAssertNil(r.score)
        XCTAssertNil(r.reports)
    }

    func testHugeProviderNumbersDoNotTrap() throws {
        XCTAssertEqual(try Providers.geonodeTraffic(#"{"data":{"bandwidth":{"data":{"default":0,"totalBandwidthInGB":1e290}}}}"#).left, Int64.max)
        XCTAssertEqual(try Providers.ipRoyalTrafficLeft(#"{"available_traffic":1e300}"#), Int64.max)
        XCTAssertEqual(Providers.int(["x": "1e300"], "x"), Int.max)
    }

    func testEmptyCidrDoesNotTrap() {
        XCTAssertEqual(Tailnet.routesOffLocal([""], local: [""]), [])
        XCTAssertNil(Cidr(""))
        XCTAssertNil(Cidr("/8"))
        XCTAssertNil(Cidr("10.0.0.0/+8"))
    }

    // MARK: G2 — a chain link's VPN profile replaces only an imported-profile hop

    func testChainLinkProfileDoesNotReplaceMullvadHop() {
        var s = AppSettings()
        let profile = VpnProfile(name: "Author's server", config: "[Interface]\nPrivateKey = x\n[Peer]\nEndpoint = 198.51.100.1:51820\n")
        let mullvad = ChainShare(chain: Chain(id: "x", name: "Travel", hops: [.vpn("mullvad:se"), .proxy(.IPROYAL)]), vpnProfile: profile)
        XCTAssertNil(mullvad.usedProfile)
        let r = s.importChain(mullvad, profiles: [])
        XCTAssertEqual(s.chains.first { $0.id == r.id }?.hop(.VPN)?.vpn, "mullvad:se")
        XCTAssertTrue(r.profiles.isEmpty)
        // An imported-profile hop takes the link's profile.
        let wg = ChainShare(chain: Chain(id: "y", name: "Home", hops: [.vpn("wg:abc"), .proxy(.IPROYAL)]), vpnProfile: profile)
        XCTAssertEqual(wg.usedProfile, profile)
        let r2 = s.importChain(wg, profiles: [])
        XCTAssertEqual(r2.profiles.count, 1)
        XCTAssertEqual(s.chains.first { $0.id == r2.id }?.hop(.VPN)?.vpn, "wg:" + r2.profiles[0].id)
    }

    // MARK: G1 — a change-IP link's host is parsed, not searched

    func testRotateLinkHostIsParsed() {
        let fake = Providers.rotateRequest(StaticProxy(type: .MOBILE, host: "h", rotateUrl: "https://evil.tld/?x=changeip.mobileproxy.space"))
        XCTAssertEqual(fake?.url, "https://evil.tld/?x=changeip.mobileproxy.space")
        let real = Providers.rotateRequest(StaticProxy(type: .MOBILE, host: "h", rotateUrl: "https://changeip.mobileproxy.space/?proxy_key=k"))
        XCTAssertEqual(real?.url, "https://changeip.mobileproxy.space/?proxy_key=k&format=json")
        XCTAssertNil(Providers.rotateRequest(StaticProxy(type: .MOBILE, host: "h", rotateUrl: "https://")))
    }

    // MARK: A10 — names refused while the tailnet node is down

    func testDownNamesFromTheLastStatus() throws {
        let st = try JSONDecoder().decode(TailnetStatus.self, from: Data(#"""
        {"running":true,"dnsName":"iphone.tail1234.ts.net.","magicDnsSuffix":"Tail1234.ts.net.",
         "peers":[{"hostname":"NAS","dnsName":"nas.tail1234.ts.net."},{"hostname":"laptop-1","dnsName":"laptop.tail1234.ts.net."}]}
        """#.utf8))
        let d = Tailnet.downNames(st)
        XCTAssertEqual(d.suffix, "tail1234.ts.net")
        XCTAssertEqual(d.names, ["iphone", "laptop", "laptop-1", "nas"])
        XCTAssertEqual(Tailnet.downNames(nil).names, [])
    }
}
