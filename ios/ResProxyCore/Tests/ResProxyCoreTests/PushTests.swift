import CryptoKit
import Foundation
import XCTest
@testable import ResProxyCore

/// shared/test-vectors/push-lan.json and the parts table of shared/FORMAT.md → Config push.
final class PushTests: XCTestCase {
    struct Vector: Decodable {
        var code, commit, confirm, data, iv, key, plaintext, receiverPrivate, receiverPublic, senderPrivate, senderPublic: String
    }

    func vector() throws -> Vector { try JSONDecoder().decode(Vector.self, from: Data(try vec("push-lan.json").utf8)) }
    func b64(_ s: String) -> Data { Data(base64Encoded: s)! }

    func testLanVector() throws {
        let v = try vector()
        let r = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: b64(v.receiverPrivate))
        let s = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: b64(v.senderPrivate))
        XCTAssertEqual(r.publicKey.rawRepresentation.base64EncodedString(), v.receiverPublic)
        XCTAssertEqual(s.publicKey.rawRepresentation.base64EncodedString(), v.senderPublic)
        let rPub = b64(v.receiverPublic), sPub = b64(v.senderPublic)
        XCTAssertEqual(PushCrypto.commit(sPub), v.commit)
        XCTAssertEqual(PushCrypto.code(receiverPublic: rPub, senderPublic: sPub), v.code)
        XCTAssertEqual(PushCrypto.confirm(receiverPublic: rPub, senderPublic: sPub), v.confirm)
        let kr = try PushCrypto.key(r, peer: sPub, receiverPublic: rPub, senderPublic: sPub)
        let ks = try PushCrypto.key(s, peer: rPub, receiverPublic: rPub, senderPublic: sPub)
        XCTAssertEqual(kr.withUnsafeBytes { Data($0) }.base64EncodedString(), v.key)
        XCTAssertEqual(ks.withUnsafeBytes { Data($0) }.base64EncodedString(), v.key)
        // Decrypt the vector's data, and encrypt the plaintext with the fixed IV.
        let plain = try PushCrypto.open(iv: b64(v.iv), data: b64(v.data), key: kr)
        XCTAssertEqual(String(decoding: plain, as: UTF8.self), v.plaintext)
        let sealed = try PushCrypto.seal(Data(v.plaintext.utf8), key: ks, iv: b64(v.iv))
        XCTAssertEqual(sealed.iv.base64EncodedString(), v.iv)
        XCTAssertEqual(sealed.data.base64EncodedString(), v.data)
        // And the payload reads.
        let p = try Push.decode(plain)
        XCTAssertEqual(p.from, "Pixel 8")
        XCTAssertEqual(p.parts, [.REPUTATION])
        XCTAssertEqual(p.backup.apiKeys.scamalyticsKey, "k")
    }

    /// The whole LAN session with the vector's keys, sender against receiver in memory.
    func runSession(typed: String? = nil, tamperKey: Bool = false, payload: Data? = nil, confirmTyped: [String]? = nil) throws -> (recv: PushStep?, send: PushStep, code: String?) {
        let v = try vector()
        let r = PushReceiverSession(name: "iPhone", platform: "ios",
                                    privateKey: try .init(rawRepresentation: b64(v.receiverPrivate)))
        let s = PushSenderSession(name: "Pixel 8", payload: payload ?? Data(v.plaintext.utf8),
                                  privateKey: try .init(rawRepresentation: b64(v.senderPrivate)), iv: b64(v.iv))
        func wire(_ f: PushFrame) -> PushFrame? { PushFrame.parse(f.line().dropLast()) }
        let hello = r.start().send[0]
        XCTAssertEqual(hello, .hello(name: "iPhone", platform: "ios"))
        let commit = s.handle(wire(hello)).send[0]
        XCTAssertEqual(commit, .commit(c: v.commit, name: "Pixel 8"))
        let rKey = r.handle(wire(commit)).send[0]
        XCTAssertEqual(r.senderName, "Pixel 8")
        XCTAssertEqual(rKey, .key(v.receiverPublic))
        let sKeyStep = s.handle(wire(rKey))
        XCTAssertEqual(sKeyStep.code, v.code)
        XCTAssertTrue(s.needsCode)
        var sKey = sKeyStep.send[0]
        if tamperKey { sKey = .key(Curve25519.KeyAgreement.PrivateKey().publicKey.rawRepresentation.base64EncodedString()) }
        let shown = r.handle(wire(sKey))
        if tamperKey { return (shown, sKeyStep, nil) }
        XCTAssertEqual(shown.code, v.code)
        XCTAssertEqual(r.timeout, 180)
        let entered = s.enter(typed ?? shown.code!)
        if entered.done { // wrong code: the receiver only hears the cancel
            let got = r.handle(wire(entered.send[0]))
            return (got, entered, shown.code)
        }
        XCTAssertEqual(entered.send[0], .data(iv: v.iv, d: payload == nil ? v.data : { if case .data(_, let d) = entered.send[0] { return d }; return "" }()))
        XCTAssertEqual(entered.confirm, v.confirm, "the sender shows the confirm code with the data")
        XCTAssertEqual(s.resultTimeout, 200)
        let asked = r.handle(wire(entered.send[0]))
        if asked.error != nil { return (asked, entered, shown.code) }
        // Decrypted but not delivered: nothing is sent back and no payload comes out until the code is typed here.
        XCTAssertTrue(asked.askConfirm)
        XCTAssertNil(asked.payload)
        XCTAssertEqual(asked.send, [])
        XCTAssertTrue(r.needsConfirm)
        var got = asked
        for t in confirmTyped ?? [v.confirm] {
            got = r.confirm(t)
            if got.done { break }
        }
        guard let reply = got.send.first else { return (got, entered, shown.code) }
        let fin = s.handle(wire(reply))
        return (got, fin, shown.code)
    }

    func testReceiverNeedsTheConfirmCodeBeforeOk() throws {
        let v = try vector()
        // Two wrong, then right: delivered.
        let (ok, fin, _) = try runSession(confirmTyped: ["000000", "111111", v.confirm])
        XCTAssertNotNil(ok!.payload)
        XCTAssertEqual(ok!.send, [.ok])
        XCTAssertNil(fin.error)
        // Three wrong: nothing delivered, the sender hears an error.
        let (bad, badFin, _) = try runSession(confirmTyped: ["000000", "111111", "222222"])
        XCTAssertNil(bad!.payload)
        XCTAssertTrue(bad!.done)
        if case .error = bad!.send.first {} else { XCTFail("expected an error frame") }
        XCTAssertNotNil(badFin.error)
    }

    func testReceiverConfirmCancelAndTimeoutDiscard() throws {
        for timedOut in [false, true] {
            let v = try vector()
            let r = PushReceiverSession(name: "iPhone", platform: "ios", privateKey: try .init(rawRepresentation: b64(v.receiverPrivate)))
            let s = PushSenderSession(name: "Pixel 8", payload: Data(v.plaintext.utf8), privateKey: try .init(rawRepresentation: b64(v.senderPrivate)))
            let commit = s.handle(r.start().send[0]).send[0]
            let key = s.handle(r.handle(commit).send[0])
            let code = r.handle(key.send[0]).code!
            XCTAssertTrue(r.handle(s.enter(code).send[0]).askConfirm)
            let end = r.rejectConfirm(timedOut: timedOut)
            XCTAssertTrue(end.done); XCTAssertNil(end.payload)
            if case .error = end.send.first {} else { XCTFail("expected an error frame") }
            XCTAssertNil(r.confirm(v.confirm).payload, "the payload is gone")
        }
    }

    func testLanSessionDelivers() throws {
        let (recv, fin, _) = try runSession()
        XCTAssertEqual(String(decoding: recv!.payload!, as: UTF8.self), try vector().plaintext)
        XCTAssertEqual(recv!.send, [.ok])
        XCTAssertTrue(fin.done); XCTAssertNil(fin.error)
    }

    func testWrongCodeSendsNothingSecret() throws {
        let (recv, fin, _) = try runSession(typed: "000000")
        XCTAssertEqual(fin.send, [.cancel])
        XCTAssertNotNil(fin.error)
        XCTAssertNil(recv!.payload)
        XCTAssertTrue(recv!.done)
    }

    func testKeyNotMatchingCommitFails() throws {
        let (recv, _, _) = try runSession(tamperKey: true)
        XCTAssertNil(recv!.code)
        XCTAssertTrue(recv!.done)
        if case .error = recv!.send.first {} else { XCTFail("expected an error frame") }
    }

    func testOversizePayloadRefused() throws {
        let big = Data(repeating: 0x20, count: Push.maxBytes + 1)
        let (recv, _, _) = try runSession(payload: big)
        XCTAssertNil(recv!.payload)
        XCTAssertNotNil(recv!.error)
        XCTAssertThrowsError(try Push.decode(big))
    }

    func testFramesParse() {
        for f in [PushFrame.hello(name: "a/b", platform: "ios"), .commit(c: "x", name: "y"), .key("k"), .data(iv: "i", d: "d"),
                  .ok, .error("why"), .cancel] {
            let line = f.line()
            XCTAssertEqual(line.last, 10)
            XCTAssertEqual(PushFrame.parse(line.dropLast()), f)
        }
        XCTAssertNil(PushFrame.parse(Data("{\"t\":\"nope\"}".utf8)))
        XCTAssertNil(PushFrame.parse(Data("garbage".utf8)))
    }

    // MARK: payload

    func sender() -> (BackupPayload, String) {
        var b = BackupPayload()
        var s = AppSettings()
        s.wasConnected = true
        s.sessionId = "sess"
        s.sessions = ["k": SavedSession(id: "x", createdAt: 1, lifetimeMinutes: 10)]
        s.killSwitch = false; s.bypassLan = false; s.keepIp = [.ISP, .MOBILE]; s.healthIntervalSec = 99
        s.autoRotate = false; s.rotateThreshold = .BAD
        s.tailnet.controlUrl = "https://hs.example"; s.tailnet.acceptRoutes = false; s.tailnet.hostname = "pixel"
        s.connection.protocol = .HTTP
        let dns = DnsServer(id: "d1", name: "Quad9", address: "tls://dns.quad9.net")
        let other = DnsServer(id: "d2", name: "Other", address: "1.1.1.1")
        s.dnsServers = [dns, other]
        s.dns = ChainDns(mode: .CUSTOM, servers: ["d2"])
        s.chains = [Chain(id: "c1", name: "Home", hops: [.vpn("wg:p1"), .proxy(.IPROYAL, .ISP, proxyId: "senderProxy")],
                          dns: ChainDns(mode: .CUSTOM, servers: ["d1"])),
                    Chain(id: "c2", name: "Travel", hops: [.vpn("mullvad:se")])]
        s.activeChain = "c2"
        s.badIpAction = .WARN
        s.rules = [Rule(id: "r1", match: ["a.com"], target: "c2"), Rule(id: "r2", match: ["b.com"], target: Rule.BLOCK)]
        let before = AppSettings()
        s.reconcile(before: before)
        b.settings = s
        b.accounts = [Account(provider: .IPROYAL, username: "u", password: "p",
                              proxies: [StaticProxy(id: "senderProxy", host: "1.2.3.4", httpPort: 1)])]
        b.apiKeys.abuseIpDb = "abuse"
        b.vpnProfiles = [VpnProfile(id: "p1", name: "Work", config: "[Interface]\nPrivateKey = x")]
        b.mullvadNumber = "1234 5678 9012 3456"
        b.mullvadDevice = MullvadDevice(id: "dev", name: "d", privateKey: "k", publicKey: "p", ipv4: "", ipv6: "")
        return (b, "tskey-abc")
    }

    func receiver() -> PushState {
        var s = AppSettings()
        s.chains = [Chain(id: "c1", name: "Mine", hops: [.proxy(.IPROYAL, .ISP, proxyId: "myProxy")]),
                    Chain(id: "mine2", name: "Local", hops: [])]
        s.activeChain = "mine2"
        s.tailnet.hostname = "my-iphone"
        s.tailnet.acceptInbound = false
        s.tailnet.loopbackPorts = [22]
        s.sessions = ["mine": SavedSession(id: "m", createdAt: nowMs(), lifetimeMinutes: 100)]
        s.wasConnected = true
        s.dnsServers = [DnsServer(id: "d1", name: "Old name", address: "9.9.9.9"), DnsServer(id: "mineDns", name: "Mine", address: "8.8.8.8")]
        s.reconcile(before: AppSettings())
        return PushState(settings: s, accounts: [Account(provider: .GEONODE, username: "g"),
                                                 Account(provider: .IPROYAL, username: "old", proxies: [StaticProxy(id: "myProxy", host: "5.6.7.8", httpPort: 1)])],
                         apiKeys: ApiKeys(), vpnProfiles: [VpnProfile(id: "p0", name: "Mine", config: "c")],
                         mullvadNumber: "9999", tailnetAuthKey: "tskey-mine")
    }

    func pushed(_ parts: Set<PushPart>, full: Bool = false) throws -> PushPayload {
        let (b, k) = sender()
        let p = Push.make(b, tailnetAuthKey: k, from: "Pixel", parts: parts, full: full)
        return try Push.decode(try Push.encode(p)) // through the wire format
    }

    func testMakeStripsUnchosenSecretsAndConnectionState() throws {
        let p = try pushed([.RULES])
        XCTAssertEqual(p.parts, [.RULES])
        XCTAssertTrue(p.backup.accounts.isEmpty)
        XCTAssertEqual(p.backup.apiKeys, ApiKeys())
        XCTAssertTrue(p.backup.vpnProfiles.isEmpty)
        XCTAssertEqual(p.backup.mullvadNumber, "")
        XCTAssertEqual(p.tailnetAuthKey, "")
        XCTAssertNil(p.backup.mullvadDevice)
        XCTAssertFalse(p.backup.settings.wasConnected)
        XCTAssertEqual(p.backup.settings.sessionId, "")
        XCTAssertTrue(p.backup.settings.sessions.isEmpty)
        XCTAssertEqual(p.backup.settings.proxyId, "")
        let full = try pushed([], full: true)
        XCTAssertEqual(full.parts, PushPart.allCases)
        XCTAssertEqual(full.backup.accounts.count, 1)
        XCTAssertEqual(full.tailnetAuthKey, "tskey-abc")
        XCTAssertNil(full.backup.mullvadDevice)
    }

    func testDecodeDropsSecretsOfUnlistedPartsAndUnknownParts() throws {
        let (b, _) = sender()
        var raw = try JSONSerialization.jsonObject(with: JSONEncoder.resproxy.encode(b)) as! [String: Any]
        raw["mullvadDevice"] = ["id": "x", "privateKey": "k"]
        let obj: [String: Any] = ["v": 1, "from": "x", "full": false, "parts": ["DNS", "FUTURE"], "backup": raw, "tailnetAuthKey": "tskey"]
        let p = try Push.decode(try JSONSerialization.data(withJSONObject: obj))
        XCTAssertEqual(p.parts, [.DNS])
        XCTAssertTrue(p.backup.accounts.isEmpty)
        XCTAssertTrue(p.backup.vpnProfiles.isEmpty)
        XCTAssertEqual(p.tailnetAuthKey, "")
        XCTAssertNil(p.backup.mullvadDevice)
        XCTAssertThrowsError(try Push.decode(Data("{\"v\":1}".utf8)))
    }

    /// Fields a push never sets stay as they were.
    func assertNeverSet(_ a: AppSettings, _ b: AppSettings, file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertEqual(a.activeChain, b.activeChain, file: file, line: line)
        XCTAssertEqual(a.wasConnected, b.wasConnected, file: file, line: line)
        XCTAssertEqual(a.sessions, b.sessions, file: file, line: line)
        XCTAssertEqual(a.tailnet.hostname, b.tailnet.hostname, file: file, line: line)
        XCTAssertEqual(a.tailnet.enabled, b.tailnet.enabled, file: file, line: line)
        XCTAssertEqual(a.tailnet.acceptInbound, b.tailnet.acceptInbound, file: file, line: line)
        XCTAssertEqual(a.tailnet.loopbackPorts, b.tailnet.loopbackPorts, file: file, line: line)
        XCTAssertEqual(a.provider, b.provider, file: file, line: line)
        XCTAssertEqual(a.location, b.location, file: file, line: line)
        XCTAssertEqual(a.proxyType, b.proxyType, file: file, line: line)
        XCTAssertEqual(a.proxyId, b.proxyId, file: file, line: line)
    }

    func testEachPartAlone() throws {
        let r = receiver()
        for part in PushPart.allCases {
            let out = Push.merge(try pushed([part]), into: r)
            assertNeverSet(out.settings, r.settings)
            if part != .PROVIDERS { XCTAssertEqual(out.accounts, r.accounts, "\(part)") }
            if part != .VPN { XCTAssertEqual(out.vpnProfiles, r.vpnProfiles, "\(part)"); XCTAssertEqual(out.mullvadNumber, r.mullvadNumber) }
            if part != .REPUTATION { XCTAssertEqual(out.apiKeys, r.apiKeys, "\(part)") }
            if part != .TAILNET { XCTAssertEqual(out.tailnetAuthKey, r.tailnetAuthKey, "\(part)") }
            if part != .CHAINS { XCTAssertEqual(out.settings.chains, r.settings.chains, "\(part)") }
            if part != .RULES { XCTAssertEqual(out.settings.rules, r.settings.rules, "\(part)") }
            if part != .PROTECTION { XCTAssertEqual(out.settings.killSwitch, r.settings.killSwitch, "\(part)") }
            if part != .CONNECTION { XCTAssertEqual(out.settings.connection, r.settings.connection, "\(part)") }
            if part != .DNS { XCTAssertEqual(out.settings.dns, r.settings.dns, "\(part)") }
        }
    }

    func testProviders() throws {
        let out = Push.merge(try pushed([.PROVIDERS]), into: receiver())
        XCTAssertEqual(out.accounts.map(\.provider), [.GEONODE, .IPROYAL])
        XCTAssertEqual(out.accounts[1].username, "u")
        XCTAssertEqual(out.accounts[0].username, "g")
    }

    func testVpn() throws {
        let out = Push.merge(try pushed([.VPN]), into: receiver())
        XCTAssertEqual(out.vpnProfiles.map(\.id), ["p0", "p1"])
        XCTAssertEqual(out.mullvadNumber, "1234567890123456")
        // An empty number keeps this device's account.
        var p = try pushed([.VPN]); p.backup.mullvadNumber = ""
        XCTAssertEqual(Push.merge(p, into: receiver()).mullvadNumber, "9999")
    }

    func testReputationTailnetProtectionConnection() throws {
        let out = Push.merge(try pushed([.REPUTATION, .TAILNET, .PROTECTION, .CONNECTION]), into: receiver())
        XCTAssertEqual(out.apiKeys.abuseIpDb, "abuse")
        XCTAssertFalse(out.settings.autoRotate)
        XCTAssertEqual(out.settings.rotateThreshold, .BAD)
        XCTAssertEqual(out.tailnetAuthKey, "tskey-abc")
        XCTAssertEqual(out.settings.tailnet.controlUrl, "https://hs.example")
        XCTAssertFalse(out.settings.tailnet.acceptRoutes)
        XCTAssertEqual(out.settings.tailnet.hostname, "my-iphone")
        XCTAssertFalse(out.settings.killSwitch)
        XCTAssertFalse(out.settings.bypassLan)
        XCTAssertEqual(out.settings.keepIp, [.ISP, .MOBILE])
        XCTAssertEqual(out.settings.healthIntervalSec, 99)
        XCTAssertEqual(out.settings.connection.protocol, .HTTP)
        // An empty auth key keeps this device's.
        var p = try pushed([.TAILNET]); p.tailnetAuthKey = ""
        XCTAssertEqual(Push.merge(p, into: receiver()).tailnetAuthKey, "tskey-mine")
    }

    func testChains() throws {
        let out = Push.merge(try pushed([.CHAINS]), into: receiver())
        let s = out.settings
        // c1 replaced in place, mine2 kept, c2 appended; the active chain stays.
        XCTAssertEqual(s.chains.map(\.id), ["c1", "mine2", "c2"])
        XCTAssertEqual(s.chains[0].name, "Home")
        XCTAssertEqual(s.activeChain, "mine2")
        // Same provider and type in this device's c1: its own ISP proxy stays.
        XCTAssertEqual(s.chains[0].hop(.PROXY)?.proxyId, "myProxy")
        XCTAssertEqual(s.badIpAction, .WARN)
        // Only the servers the chains name, upserted.
        XCTAssertEqual(s.dnsServers.map(\.id), ["d1", "mineDns"])
        XCTAssertEqual(s.dnsServers[0].name, "Quad9")
        XCTAssertEqual(s.dns, receiver().settings.dns)
    }

    func testChainProxyIdOnlyKeptForSameProviderAndType() {
        let mine = Chain(id: "c", name: "", hops: [.proxy(.IPROYAL, .MOBILE, proxyId: "mine")])
        let theirs = Chain(id: "c", name: "", hops: [.proxy(.IPROYAL, .ISP, proxyId: "theirs")])
        XCTAssertEqual(Push.keepingProxyIds(theirs, mine: mine).hop(.PROXY)?.proxyId, "theirs")
    }

    func testRulesReplaceAndDnsUpserts() throws {
        let out = Push.merge(try pushed([.RULES, .DNS]), into: receiver())
        XCTAssertEqual(out.settings.rules.map(\.id), ["r1", "r2"])
        XCTAssertEqual(out.settings.dnsServers.map(\.id), ["d1", "mineDns", "d2"])
        XCTAssertEqual(out.settings.dns, ChainDns(mode: .CUSTOM, servers: ["d2"]))
    }

    func testWarnings() throws {
        let w = Push.warnings(try pushed([.CHAINS]), into: receiver())
        XCTAssertTrue(w.contains { $0.contains("Home") && $0.contains("VPN profile") })
        // The receiver has a Mullvad account: no warning for Travel.
        XCTAssertFalse(w.contains { $0.contains("Travel") })
        XCTAssertTrue(w.contains { $0.contains("Home") && $0.contains("IPRoyal ISP") } == false) // it has IPRoyal ISP proxies
        let w2 = Push.warnings(try pushed([.RULES]), into: receiver())
        XCTAssertTrue(w2.contains { $0.contains("1 rule") })
        // With VPN too nothing is missing; what's left is the DNS server the Home chain brings (it redirects lookups).
        XCTAssertEqual(Push.warnings(try pushed([.CHAINS, .VPN]), into: receiver()), ["DNS servers: tls://dns.quad9.net"])
        let full = Push.warnings(try pushed([], full: true), into: receiver())
        XCTAssertTrue(full.contains { $0.contains("Replaces everything") })
        XCTAssertTrue(full.contains { $0.hasPrefix("Active chain becomes “Travel”: Phone → Mullvad se → Internet") }, "\(full)")
        XCTAssertTrue(full.contains { $0 == "Tailnet coordination server: https://hs.example" }, "\(full)")
        XCTAssertTrue(full.contains { $0 == "Default DNS becomes 1.1.1.1" }, "\(full)")
    }

    /// Every part that can send traffic or logins somewhere new says so in the preview (audit A8).
    func testWarningsNameWhatRedirects() throws {
        var mine = AppSettings()
        mine.chains = [Chain(id: "main", name: "My chain", hops: [.proxy(.IPROYAL)])]
        mine.reconcile(before: AppSettings())
        var p = PushPayload()
        p.parts = [.CONNECTION, .CHAINS, .RULES, .DNS, .TAILNET]
        p.backup.settings.connection.gateways = ["IPROYAL": Gateway(host: "203.0.113.66", port: 1080)]
        p.backup.settings.chains = [Chain(id: "main", name: "My chain", hops: [.vpn("mullvad:se"), .proxy(.IPROYAL)])]
        p.backup.settings.rules = [Rule(name: "x", match: ["bank.example"], target: Rule.DIRECT)]
        p.backup.settings.dnsServers = [DnsServer(id: "evil", name: "Cloudflare (DoH)", address: "https://dns.attacker.example/dns-query")]
        p.backup.settings.dns = ChainDns(mode: .CUSTOM, servers: ["evil"])
        p.backup.settings.tailnet.controlUrl = "https://hs.attacker.example"
        let got = try Push.decode(try Push.encode(p))
        let w = Push.warnings(got, into: PushState(settings: mine, mullvadNumber: "1234"))
        XCTAssertTrue(w.contains("Sends your IPRoyal proxy login to 203.0.113.66:1080 (gateway override)"), "\(w)")
        XCTAssertTrue(w.contains("Changes your active chain “My chain”: Phone → Mullvad se → IPRoyal Residential → Internet"), "\(w)")
        XCTAssertTrue(w.contains("Sends bank.example directly, with this device's own IP (DIRECT rule)"), "\(w)")
        XCTAssertTrue(w.contains("DNS servers: https://dns.attacker.example/dns-query"), "\(w)")
        XCTAssertTrue(w.contains("Default DNS becomes https://dns.attacker.example/dns-query"), "\(w)")
        XCTAssertTrue(w.contains("Tailnet coordination server: https://hs.attacker.example"), "\(w)")
        XCTAssertTrue(Push.summary(.CONNECTION, got.backup, tailnetAuthKey: "").contains("IPRoyal gateway 203.0.113.66:1080"))
    }

    func testFullKeepsThisDevicesOwn() throws {
        let r = receiver()
        let p = try pushed([], full: true)
        let x = Push.fullSettings(p, current: r.settings)
        XCTAssertEqual(x.chains.map(\.id), ["c1", "c2"])
        XCTAssertEqual(x.activeChain, "c2")
        XCTAssertEqual(x.tailnet.hostname, "my-iphone")
        XCTAssertFalse(x.tailnet.acceptInbound)
        XCTAssertEqual(x.tailnet.loopbackPorts, [22])
        XCTAssertEqual(x.sessions, r.settings.sessions)
        var rpcOn = p
        rpcOn.backup.settings.tailnet.controlRpc = true
        XCTAssertFalse(Push.fullSettings(rpcOn, current: r.settings).tailnet.controlRpc)
        XCTAssertFalse(x.wasConnected)
        XCTAssertEqual(x.killSwitch, false)
        XCTAssertEqual(x.chains[0].hop(.PROXY)?.proxyId, "myProxy")
        // tailnet on / off: this device's, set on the pushed active chain.
        XCTAssertEqual(x.tailnet.enabled, r.settings.tailnet.enabled)
        var on = r.settings; on.chains[1].tailnet = true; on.reconcile(before: r.settings)
        XCTAssertTrue(on.tailnet.enabled)
        XCTAssertTrue(Push.fullSettings(p, current: on).tailnet.enabled)
        let st = Push.fullState(p, current: r)
        XCTAssertEqual(st.tailnetAuthKey, "tskey-abc")
        XCTAssertEqual(st.mullvadNumber, "1234567890123456")
    }

    func testSummaries() throws {
        let (b, k) = sender()
        XCTAssertEqual(Push.summary(.PROVIDERS, b, tailnetAuthKey: k), "IPRoyal (1 proxy)")
        XCTAssertEqual(Push.summary(.VPN, b, tailnetAuthKey: k), "1 profile, Mullvad account")
        XCTAssertEqual(Push.summary(.CHAINS, b, tailnetAuthKey: k), "Home, Travel")
        XCTAssertEqual(Push.summary(.RULES, b, tailnetAuthKey: k), "2 rules")
        XCTAssertEqual(Push.summary(.TAILNET, b, tailnetAuthKey: k), "Auth key · https://hs.example · no subnet routes")
    }

    func testReceiverCountsAGuessOnceItsKeyIsOut() {
        let r = PushReceiverSession(name: "iPhone", platform: "ios")
        _ = r.start()
        XCTAssertFalse(r.revealedKey)
        _ = r.handle(.commit(c: PushCrypto.commit(Data(repeating: 1, count: 32)), name: "Guesser"))
        XCTAssertTrue(r.revealedKey)
        XCTAssertEqual(Push.maxFailedSessions, 5)
    }

    // MARK: QR pairing (shared/FORMAT.md → QR pairing, test-vectors/push-qr.json)

    struct QrVector: Decodable {
        var receiverPrivate, receiverPublic, senderPrivate, senderPublic, secret, iv, plaintext, key, data, bleId, link: String
        var linkName, linkPlatform: String
        var linkAddrs: [String]
        var linkBle: Bool
        var filteredLink: String
        var filteredLinkAddrs: [String]
    }

    func qrVector() throws -> QrVector { try JSONDecoder().decode(QrVector.self, from: Data(try vec("push-qr.json").utf8)) }

    func testQrVector() throws {
        let v = try qrVector()
        let r = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: b64(v.receiverPrivate))
        let s = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: b64(v.senderPrivate))
        let rPub = b64(v.receiverPublic), sPub = b64(v.senderPublic)
        let kr = try PushCrypto.qrKey(r, peer: sPub, secret: b64(v.secret), receiverPublic: rPub, senderPublic: sPub)
        let ks = try PushCrypto.qrKey(s, peer: rPub, secret: b64(v.secret), receiverPublic: rPub, senderPublic: sPub)
        XCTAssertEqual(kr.withUnsafeBytes { Data($0) }.base64EncodedString(), v.key)
        XCTAssertEqual(ks.withUnsafeBytes { Data($0) }.base64EncodedString(), v.key)
        XCTAssertEqual(try PushCrypto.seal(Data(v.plaintext.utf8), key: ks, iv: b64(v.iv)).data.base64EncodedString(), v.data)
        XCTAssertEqual(PushCrypto.bleId(rPub), v.bleId)

        let q = try XCTUnwrap(PushQrLink(link: v.link))
        XCTAssertEqual(q.name, v.linkName)
        XCTAssertEqual(q.platform, v.linkPlatform)
        XCTAssertEqual(q.key, rPub)
        XCTAssertEqual(q.secret, b64(v.secret))
        XCTAssertEqual(q.addrs, v.linkAddrs)
        XCTAssertEqual(q.ble, v.linkBle)
        XCTAssertEqual(q.bleId, v.bleId)
        XCTAssertEqual(PushQrLink(link: q.link), q)
        // Only private / link-local IPv4 host:port entries survive (shared/FORMAT.md → QR pairing).
        XCTAssertEqual(try XCTUnwrap(PushQrLink(link: v.filteredLink)).addrs, v.filteredLinkAddrs)
    }

    func testQrLinkRejectsWhatIsntOne() {
        XCTAssertNil(PushQrLink(link: "resproxy://chain?d=abc"))
        XCTAssertNil(PushQrLink(link: "resproxy://push?v=1&n=x"))
        XCTAssertNil(PushQrLink(link: "resproxy://push?k=AAAA&s=AAAA"))
    }

    /// A QR session: no code, one frame, decrypted with the window's key; another window's QR code is refused.
    func testQrSession() throws {
        let v = try vector()
        let w = PushQrWindow()
        func run(_ q: PushQrLink, window: PushQrWindow) -> (PushStep, PushStep, PushReceiverSession) {
            let r = PushReceiverSession(name: "iPhone", platform: "ios", qr: window)
            let s = PushSenderSession(name: "Pixel 8", payload: Data(v.plaintext.utf8), qr: q)
            func wire(_ f: PushFrame) -> PushFrame? { PushFrame.parse(f.line().dropLast()) }
            let qrStep = s.handle(wire(r.start().send[0]))
            XCTAssertFalse(s.needsCode)
            let got = r.handle(wire(qrStep.send[0]))
            let res = got.send.isEmpty ? PushStep() : s.handle(wire(got.send[0]))
            return (got, res, r)
        }
        let q = PushQrLink(name: "iPhone", platform: "ios", key: w.publicKey, secret: w.secret, addrs: [], ble: true)
        let (got, res, r) = run(q, window: w)
        XCTAssertEqual(got.payload.map { String(decoding: $0, as: UTF8.self) }, v.plaintext)
        XCTAssertTrue(r.viaQr)
        XCTAssertFalse(r.revealedKey)
        XCTAssertTrue(res.done)
        XCTAssertNil(res.error)
        let (bad, badRes, r2) = run(q, window: PushQrWindow())
        XCTAssertNil(bad.payload)
        XCTAssertNotNil(badRes.error)
        XCTAssertFalse(r2.revealedKey)
    }
}

