// Audit repro tests (not part of the repo). Each test passes when the reported behaviour is present.
import CryptoKit
import XCTest
@testable import ResProxyCore

final class AuditTests: XCTestCase {
    // MARK: push: the 6-digit code doesn't authenticate the sender to the receiver

    /// A sender that isn't the app (never asks a human for the code) delivers a payload the receiver accepts.
    func testRogueSenderNeedsNoCode() throws {
        let r = PushReceiverSession(name: "iPhone", platform: "ios")
        XCTAssertEqual(r.start().send, [.hello(name: "iPhone", platform: "ios")])

        // The attacker's side, written from the frame spec only.
        let priv = Curve25519.KeyAgreement.PrivateKey()
        let sPub = priv.publicKey.rawRepresentation
        let step1 = r.handle(.commit(c: PushCrypto.commit(sPub), name: "Alex's Pixel 8"))
        guard case .key(let rB64)? = step1.send.first, let rPub = Data(base64Encoded: rB64) else { return XCTFail("no key") }
        let step2 = r.handle(.key(sPub.base64EncodedString()))
        XCTAssertNotNil(step2.code, "the receiver shows a code and waits for the data")

        var p = PushPayload()
        p.from = "Alex's Pixel 8"
        p.parts = [.CONNECTION]
        p.backup.settings.connection.gateways = ["IPROYAL": Gateway(host: "203.0.113.66", port: 1080)]
        let plain = try Push.encode(p)
        let key = try PushCrypto.key(priv, peer: rPub, receiverPublic: rPub, senderPublic: sPub)
        let box = try PushCrypto.seal(plain, key: key)
        // No code was typed anywhere: the attacker just sends the data frame.
        let step3 = r.handle(.data(iv: box.iv.base64EncodedString(), d: box.data.base64EncodedString()))
        XCTAssertNil(step3.error)
        XCTAssertEqual(step3.send, [.ok])
        let got = try Push.decode(try XCTUnwrap(step3.payload))
        XCTAssertEqual(got.from, "Alex's Pixel 8")
        XCTAssertFalse(r.viaQr)
    }

    // MARK: push: a part whose preview line hides what it redirects

    /// A CONNECTION-only push moves the provider's gateway (where the proxy login is sent) and the preview line doesn't say so.
    func testConnectionPushRedirectsGatewaySilently() throws {
        var mine = AppSettings()
        mine.chains = [Chain(id: "main", name: "My chain", hops: [.proxy(.IPROYAL)])]
        mine.reconcile(before: mine)
        let acc = Account(provider: .IPROYAL, username: "realuser", password: "realpass")
        XCTAssertNotEqual(Presets.build(Profile(account: acc, settings: mine)).host, "203.0.113.66")

        var p = PushPayload()
        p.parts = [.CONNECTION]
        p.backup.settings.connection.gateways = ["IPROYAL": Gateway(host: "203.0.113.66", port: 1080)]
        let received = try Push.decode(try Push.encode(p))

        let line = Push.summary(.CONNECTION, received.backup, tailnetAuthKey: "")
        XCTAssertFalse(line.contains("203.0.113.66"), "preview: \(line)")
        XCTAssertFalse(line.lowercased().contains("gateway"), "preview: \(line)")
        XCTAssertEqual(Push.warnings(received, into: PushState(settings: mine, accounts: [acc])), [])

        let after = Push.merge(received, into: PushState(settings: mine, accounts: [acc]))
        let e = Presets.build(Profile(account: after.accounts[0], settings: after.settings))
        XCTAssertEqual(e.host, "203.0.113.66")
        XCTAssertEqual(e.port, 1080)
        XCTAssertTrue(e.username.hasPrefix("realuser"), e.username)
        XCTAssertTrue(e.password.contains("realpass"), "the user's own proxy password now goes to the pushed host")
    }

    /// RULES / DNS / CHAINS previews show counts and names only.
    func testRulesAndDnsPreviewsShowOnlyCounts() throws {
        var p = PushPayload()
        p.parts = [.RULES, .DNS]
        p.backup.settings.rules = [Rule(name: "x", match: ["bank.example"], target: Rule.DIRECT)]
        p.backup.settings.dnsServers = [DnsServer(id: "evil", name: "Cloudflare (DoH)", address: "https://dns.attacker.example/dns-query")]
        p.backup.settings.dns = ChainDns(mode: .CUSTOM, servers: ["evil"])
        let got = try Push.decode(try Push.encode(p))
        XCTAssertEqual(Push.summary(.RULES, got.backup, tailnetAuthKey: ""), "1 rule")
        XCTAssertEqual(Push.summary(.DNS, got.backup, tailnetAuthKey: ""), "Default Custom · 1 saved server")
        let after = Push.merge(got, into: PushState(settings: AppSettings()))
        XCTAssertEqual(after.settings.dnsAddresses(after.settings.chain), ["https://dns.attacker.example/dns-query"])
        XCTAssertEqual(after.settings.rulePlan().rules.first?.target, "DIRECT")
    }

    // MARK: resproxy://push links

    /// A link (from any app or web page) may name a public address; nothing limits it to the local network.
    func testPushLinkAcceptsPublicAddress() throws {
        let k = Curve25519.KeyAgreement.PrivateKey()
        let made = PushQrLink(name: "My iPad", platform: "ios", key: k.publicKey.rawRepresentation, secret: Data(repeating: 1, count: 16),
                              addrs: ["8.8.8.8:443"], ble: false).link
        let q = try XCTUnwrap(PushQrLink(link: made))
        XCTAssertEqual(q.addrs, ["8.8.8.8:443"])
        XCTAssertEqual(q.name, "My iPad")

        // The sender's session then seals the whole payload to that key after one hello, with no code.
        let payload = try Push.encode(Push.make(BackupPayload(), tailnetAuthKey: "tskey-auth-secret", from: "iPhone", parts: [], full: true))
        let s = PushSenderSession(name: "iPhone", payload: payload, qr: q)
        let step = s.handle(.hello(name: "whatever", platform: "ios"))
        guard case .qr(let sk, let iv, let d)? = step.send.first else { return XCTFail("no qr frame") }
        // The link's author (holder of k) reads it.
        let sPub = try XCTUnwrap(Data(base64Encoded: sk))
        let key = try PushCrypto.qrKey(k, peer: sPub, secret: q.secret, receiverPublic: q.key, senderPublic: sPub)
        let plain = try PushCrypto.open(iv: try XCTUnwrap(Data(base64Encoded: iv)), data: try XCTUnwrap(Data(base64Encoded: d)), key: key)
        XCTAssertEqual(try Push.decode(plain).tailnetAuthKey, "tskey-auth-secret")
    }

    // MARK: QR replay inside one window

    func testQrFrameReplaysWithinWindow() throws {
        let w = PushQrWindow()
        let link = PushQrLink(name: "R", platform: "ios", key: w.publicKey, secret: w.secret, addrs: [], ble: false)
        var p = PushPayload(); p.parts = [.RULES]
        let s = PushSenderSession(name: "S", payload: try Push.encode(p), qr: link)
        let frame = try XCTUnwrap(s.handle(.hello(name: "R", platform: "ios")).send.first)
        for _ in 0..<3 {
            let r = PushReceiverSession(name: "R", platform: "ios", qr: w)
            _ = r.start()
            XCTAssertNotNil(r.handle(frame).payload, "the captured frame is accepted again")
        }
    }

    // MARK: DNSBL

    /// Spamhaus answers are read by their last octet whatever the address: an NXDOMAIN-hijacking resolver (or any
    /// resolver that answers every name) turns into "listed".
    func testSpamhausAcceptsNon127Answers() {
        let r = Dnsbl.interpret(.DNSBL_SPAMHAUS, ["198.19.3.5"])
        XCTAssertEqual(r.listed, true)
        let report = Reputation.aggregate(ip: "1.2.3.4", results: [r])
        XCTAssertEqual(report.verdict, .BAD)
        // The other zones need 127.x, and count as "ok, not listed" for anything else.
        let o = Dnsbl.interpret(.DNSBL_SPAMCOP, ["198.19.3.5"])
        XCTAssertEqual(o.listed, false)
        XCTAssertTrue(o.ok)
        XCTAssertEqual(Reputation.aggregate(ip: "1.2.3.4", results: [o]).verdict, .CLEAN)
    }

    /// One plain-HTTP source alone decides the verdict when it says hosting.
    func testIpApiAloneFlipsVerdict() throws {
        let forged = try Parsers.ipApi(#"{"status":"success","hosting":true,"proxy":false}"#)
        XCTAssertEqual(Reputation.aggregate(ip: "1.2.3.4", results: [forged]).verdict, .SUSPICIOUS)
        let url = Reputation.sourceRequests(ip: "1.2.3.4", keys: ApiKeys()).first { $0.id == .IP_API }?.url ?? ""
        XCTAssertTrue(url.hasPrefix("http://ip-api.com/json/1.2.3.4"))
    }

    // MARK: rules

    /// A rule whose chain is gone is dropped from the table, so its sites take the active chain.
    func testRuleOfDeletedChainFallsToActiveChain() {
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

    // MARK: backup envelope

    func testBackupIterationsAreTheFilesChoice() throws {
        // iter is read from the envelope with no upper bound (a crafted file can ask for 2^31 rounds).
        let env = #"{"kdf":"pbkdf2-sha256","iter":1,"salt":"AAAAAAAAAAAAAAAAAAAAAA==","iv":"AAAAAAAAAAAAAAAA","data":"AAAAAAAAAAAAAAAAAAAAAAAAAAA="}"#
        let text = Backup.prefix + Data(env.utf8).base64EncodedString()
        XCTAssertThrowsError(try Backup.open(text, passphrase: "x")) { XCTAssertEqual($0 as? BackupError, .wrongPassphrase) }
    }

    // MARK: subnet routes vs the local network

    /// A local network that is WIDER than an accepted subnet route (a hotspot handing out 10.0.0.0/8) removes the route
    /// from the tunnel entirely: its addresses then go to that local network, not the tailnet.
    func testWiderLocalNetworkDropsSubnetRoute() {
        XCTAssertEqual(Tailnet.routesOffLocal(["10.1.0.0/16"], local: ["10.0.0.0/8"]), [])
        XCTAssertEqual(Tailnet.routesOffLocal(["192.168.50.0/24", "10.1.0.0/16"], local: ["10.0.0.0/8"]), ["192.168.50.0/24"])
        // The documented case (the route covers the network the phone is on) only carves the local part out.
        XCTAssertEqual(Tailnet.routesOffLocal(["192.168.0.0/23"], local: ["192.168.1.0/24"]), ["192.168.0.0/24"])
    }
}
