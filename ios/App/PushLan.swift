// Config push over the local network (shared/FORMAT.md → Config push → LAN transport): the receiver's listener with its
// Bonjour advert, the sender's browser, and both sides' sessions over Network.framework. The protocol itself (frames,
// keys, code, encryption) is ResProxyCore's PushReceiverSession / PushSenderSession. Payloads, keys and codes are never
// logged.

import Foundation
import Network
import ResProxyCore

struct PushNetError: LocalizedError {
    let message: String
    init(_ m: String) { message = m }
    var errorDescription: String? { message }
}

/// A byte stream a push session runs over: a TCP connection (`NWChannel`) or a Bluetooth L2CAP channel (`StreamChannel`).
protocol PushChannel: AnyObject {
    /// Outgoing channels: wait until usable (or fail).
    func start(timeout: TimeInterval) async throws
    func write(_ d: Data) async throws
    /// The next bytes; throws once the channel is closed.
    func read() async throws -> Data
    func cancel()
}

/// What push connections may use: never our own tunnel (utun / ipsec), so a VPN without LAN bypass doesn't pull the
/// LAN into it; peer-to-peer Wi-Fi (AWDL) too, so two iPhones meet even where the router blocks multicast.
enum PushNet {
    private static let monitor: NWPathMonitor = {
        let m = NWPathMonitor()
        m.start(queue: DispatchQueue(label: "dev.resproxy.push.path"))
        return m
    }()

    static func warmUp() { _ = monitor }

    static func parameters() -> NWParameters {
        let p = NWParameters.tcp
        p.includePeerToPeer = true
        p.prohibitedInterfaceTypes = [.cellular]
        let tunnels = monitor.currentPath.availableInterfaces.filter { $0.name.hasPrefix("utun") || $0.name.hasPrefix("ipsec") }
        if !tunnels.isEmpty { p.prohibitedInterfaces = tunnels }
        return p
    }

    /// This device's IPv4 addresses on Wi-Fi / Ethernet (en*), for the QR code.
    static func localAddresses() -> [String] {
        var out: [String] = []
        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0 else { return [] }
        defer { freeifaddrs(head) }
        var p = head
        while let i = p {
            defer { p = i.pointee.ifa_next }
            let name = String(cString: i.pointee.ifa_name)
            guard name.hasPrefix("en"), let sa = i.pointee.ifa_addr, sa.pointee.sa_family == UInt8(AF_INET),
                  i.pointee.ifa_flags & UInt32(IFF_UP) != 0 else { continue }
            var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            guard getnameinfo(sa, socklen_t(sa.pointee.sa_len), &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0 else { continue }
            let a = String(cString: host)
            if !a.hasPrefix("169.254.") && !out.contains(a) { out.append(a) }
        }
        return out
    }
}

/// A TCP connection through Network.framework.
final class NWChannel: PushChannel, @unchecked Sendable {
    let conn: NWConnection
    private let queue = DispatchQueue(label: "dev.resproxy.push.conn")

    /// `incoming`: a listener's connection, started here.
    init(_ c: NWConnection, incoming: Bool = false) {
        conn = c
        if incoming { c.start(queue: queue) }
    }

    func start(timeout: TimeInterval) async throws {
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            var done = false
            let finish: (Error?) -> Void = { e in
                guard !done else { return }
                done = true
                if let e { cont.resume(throwing: e) } else { cont.resume() }
            }
            conn.stateUpdateHandler = { [weak self] st in
                switch st {
                case .ready: finish(nil)
                case .failed(let e): finish(PushNetError(Self.describe(e)))
                case .waiting(let e): finish(PushNetError(Self.describe(e))); self?.conn.cancel()
                case .cancelled: finish(PushNetError("Connection closed"))
                default: break
                }
            }
            conn.start(queue: queue)
            queue.asyncAfter(deadline: .now() + timeout) { [weak self] in
                finish(PushNetError("The other device didn't answer"))
                if !done { self?.conn.cancel() }
            }
        }
    }

    static func describe(_ e: NWError) -> String {
        if case .dns(let code) = e, code == -65570 { return "Local network access is off: allow it in iOS Settings → ResProxy → Local Network" }
        if case .posix(let p) = e {
            switch p {
            case .ECONNREFUSED: return "The other device refused the connection (is Accept configs still on there?)"
            case .ETIMEDOUT, .EHOSTUNREACH, .ENETUNREACH: return "Can't reach the other device on this network"
            default: break
            }
        }
        return e.localizedDescription
    }

    func write(_ d: Data) async throws {
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            conn.send(content: d, completion: .contentProcessed { e in
                if let e { cont.resume(throwing: PushNetError(Self.describe(e))) } else { cont.resume() }
            })
        }
    }

    func read() async throws -> Data {
        try await withCheckedThrowingContinuation { cont in
            conn.receive(minimumIncompleteLength: 1, maximumLength: 256 * 1024) { data, _, complete, err in
                if let data, !data.isEmpty { cont.resume(returning: data); return }
                if let err { cont.resume(throwing: PushNetError(Self.describe(err))); return }
                cont.resume(throwing: PushNetError(complete ? "The other device closed the connection" : "Connection lost"))
            }
        }
    }

    func cancel() { conn.cancel() }

    /// A listener's connection: started here; `done(true)` once it's ready on Wi-Fi / Ethernet (or peer-to-peer Wi-Fi),
    /// `done(false)` (and cancelled) on anything else — the tunnel, cellular, loopback — or when it never gets ready.
    func startIncoming(_ done: @escaping @Sendable (Bool) -> Void) {
        var finished = false
        let finish: (Bool) -> Void = { [conn] ok in
            guard !finished else { return }
            finished = true
            if !ok { conn.cancel() }
            done(ok)
        }
        conn.stateUpdateHandler = { [conn] st in
            switch st {
            case .ready:
                conn.stateUpdateHandler = nil
                finish(conn.currentPath.map(Self.onLan) ?? false)
            case .failed, .cancelled: finish(false)
            default: break
            }
        }
        conn.start(queue: queue)
        queue.asyncAfter(deadline: .now() + 10) { finish(false) }
    }

    /// Wi-Fi, Ethernet or peer-to-peer Wi-Fi (AWDL): what the LAN listener accepts (shared/FORMAT.md → LAN transport).
    static func onLan(_ path: NWPath) -> Bool {
        if path.usesInterfaceType(.wifi) || path.usesInterfaceType(.wiredEthernet) { return true }
        let name = path.availableInterfaces.first?.name ?? ""
        return name.hasPrefix("awdl") || name.hasPrefix("llw")
    }

    /// The other end's address, for the preview ("192.168.1.23").
    var peer: String {
        if case .hostPort(let h, _) = conn.endpoint {
            switch h {
            case .ipv4(let a): return "\(a)"
            case .ipv6(let a): return "\(a)"
            case .name(let n, _): return n
            @unknown default: return "\(h)"
            }
        }
        return "\(conn.endpoint)"
    }
}

/// One JSON frame per line over a channel, each read with a timeout.
final class LineConnection: @unchecked Sendable {
    let channel: PushChannel
    /// "LAN" or "Bluetooth".
    let via: String
    /// The other end as the transport sees it (an address on the LAN), for the preview; "" when unknown.
    let peer: String
    private var buffer = Data()
    private var timedOut = false
    private let lock = NSLock()
    /// Payload frames are base64 of at most 1 MiB plus the tag.
    static let maxLine = 2 << 20

    init(_ c: PushChannel, via: String, peer: String = "") { channel = c; self.via = via; self.peer = peer }

    /// Waits until an outgoing channel is ready (or fails).
    func start(timeout: TimeInterval = 15) async throws { try await channel.start(timeout: timeout) }

    func send(_ f: PushFrame) async throws { try await channel.write(f.line()) }

    /// The next frame (nil: a line that isn't one). Throws when the channel ends or `timeout` passes.
    func receive(timeout: TimeInterval) async throws -> PushFrame? {
        let timer = DispatchWorkItem { [weak self] in
            guard let self else { return }
            self.lock.lock(); self.timedOut = true; self.lock.unlock()
            self.channel.cancel()
        }
        DispatchQueue.global().asyncAfter(deadline: .now() + timeout, execute: timer)
        defer { timer.cancel() }
        while true {
            if let i = buffer.firstIndex(of: 10) {
                let line = buffer[buffer.startIndex..<i]
                buffer.removeSubrange(buffer.startIndex...i)
                return PushFrame.parse(Data(line))
            }
            guard buffer.count <= Self.maxLine else { throw PushNetError("The other device sent too much") }
            do {
                buffer.append(try await channel.read())
            } catch {
                let t = lock.withLock { timedOut }
                throw t ? PushNetError("The other device stopped answering") : error
            }
        }
    }

    func send(_ frames: [PushFrame]) async throws { for f in frames { try await send(f) } }

    /// Sends what's left (an error or cancel), then closes.
    func close(after frames: [PushFrame] = []) async {
        for f in frames { try? await send(f) }
        channel.cancel()
    }
}

/// The receiving side for the LAN and Bluetooth, while "Accept configs" is on and the app is in the foreground: the TCP
/// listener on 47332 (any free port if that's taken) with its `_resproxy._tcp` advert, and the sessions the Bluetooth
/// receiver hands over. One session at a time.
@MainActor
final class LanPushReceiver {
    /// The session's code, the sender's name (from its commit, not trusted) and the transport: show "Enter this code on …".
    var onCode: ((String, String, String) -> Void)?
    /// The payload was decrypted: ask the user for the confirm code shown on the sender (sender's name, transport,
    /// peer address, tries left, whether the last one was wrong). Answer with `submitConfirm` / `cancelSession`.
    var onConfirm: ((String, String, String, Int, Bool) -> Void)?
    /// The decrypted payload (still to be decoded) once the confirm code matched: sender's name, transport, peer address.
    var onPayload: ((Data, String, String, String) -> Void)?
    /// A session ended without a payload (why), or nil when the code dialog should just close.
    var onEnded: ((String?) -> Void)?
    /// The listener failed (e.g. Local Network access off).
    var onError: ((String?) -> Void)?
    /// Too many sessions got our key without delivering anything (someone guessing the code): close the window.
    var onTooMany: (() -> Void)?
    /// The listener's port changed (the QR code carries it).
    var onPort: ((UInt16?) -> Void)?
    /// Such sessions since `start`.
    private var failed = 0

    private var listener: NWListener?
    private var current: LineConnection?
    private var session: PushReceiverSession?
    private var name = ""
    /// The window's QR key: a sender that scanned the QR code needs no code.
    private(set) var qr: PushQrWindow?
    /// Our own advert's name as registered (the sender's list leaves it out).
    private(set) var ownServiceName: String?
    private(set) var port: UInt16?
    var running: Bool { listener != nil }

    func start(name: String, qr: PushQrWindow) {
        self.qr = qr
        guard listener == nil else { return }
        self.name = name
        failed = 0
        listen(port: NWEndpoint.Port(rawValue: Push.port)!)
    }

    private func listen(port: NWEndpoint.Port) {
        let params = NWParameters.tcp
        params.allowLocalEndpointReuse = true
        params.includePeerToPeer = true
        // Wi-Fi / Ethernet only (shared/FORMAT.md → LAN transport): never cellular, loopback or our own tunnel.
        params.prohibitedInterfaceTypes = [.cellular, .loopback]
        guard let l = try? NWListener(using: params, on: port) else {
            if port != .any { listen(port: .any) } else { onError?("Couldn't listen on the local network") }
            return
        }
        l.service = NWListener.Service(name: name, type: Push.serviceType, domain: nil,
                                       txtRecord: NWTXTRecord(["v": "1", "platform": "ios"]))
        l.serviceRegistrationUpdateHandler = { [weak self] change in
            if case .add(let ep) = change, case .service(let n, _, _, _) = ep {
                Task { @MainActor in self?.ownServiceName = n }
            }
        }
        l.stateUpdateHandler = { [weak self, weak l] st in
            Task { @MainActor in
                guard let self, let l, self.listener === l else { return }
                switch st {
                case .failed(let e):
                    l.cancel()
                    self.listener = nil
                    self.port = nil
                    // 47332 taken (another app or install): any free port, Bonjour carries it.
                    if port != .any { self.listen(port: .any) } else { self.onError?(NWChannel.describe(e)) }
                case .waiting(let e):
                    self.onError?(NWChannel.describe(e))
                case .ready:
                    self.onError?(nil)
                    self.port = l.port?.rawValue
                    self.onPort?(self.port)
                default: break
                }
            }
        }
        l.newConnectionHandler = { [weak self] c in
            let ch = NWChannel(c)
            ch.startIncoming { [weak self] lan in
                guard lan else { return }
                Task { @MainActor [weak self] in self?.accept(LineConnection(ch, via: "LAN", peer: ch.peer)) }
            }
        }
        listener = l
        l.start(queue: .main)
    }

    func stop() {
        listener?.cancel(); listener = nil
        ownServiceName = nil
        port = nil
        qr = nil
        cancelSession()
    }

    /// The user closed the code dialog.
    func cancelSession() {
        if confirmWaiter != nil {
            // Waiting for the confirm code: the session tells the sender and ends itself.
            resumeConfirm(.cancel)
            return
        }
        if let c = current { Task { await c.close(after: [.cancel]) } }
        current = nil
        session = nil
    }

    // MARK: confirm code (shared/FORMAT.md → LAN transport, step 7)

    enum ConfirmAnswer { case code(String), cancel, timeout }
    private var confirmWaiter: CheckedContinuation<ConfirmAnswer, Never>?
    private var confirmTimer: Task<Void, Never>?

    /// The code the user typed from the sending device's screen.
    func submitConfirm(_ code: String) { resumeConfirm(.code(code)) }

    private func resumeConfirm(_ a: ConfirmAnswer) {
        confirmTimer?.cancel(); confirmTimer = nil
        let w = confirmWaiter
        confirmWaiter = nil
        w?.resume(returning: a)
    }

    private func waitConfirm(until deadline: Date) async -> ConfirmAnswer {
        await withCheckedContinuation { cont in
            confirmWaiter = cont
            let left = max(0, deadline.timeIntervalSinceNow)
            confirmTimer = Task { [weak self] in
                try? await Task.sleep(nanoseconds: UInt64(left * 1_000_000_000))
                guard !Task.isCancelled else { return }
                self?.resumeConfirm(.timeout)
            }
        }
    }

    /// A connection from the listener or the Bluetooth receiver.
    func accept(_ c: LineConnection) {
        guard current == nil else {
            // One session at a time.
            Task { await c.close(after: [.error("busy: another device is sending")]) }
            return
        }
        let s = PushReceiverSession(name: name, platform: "ios", qr: qr)
        current = c
        session = s
        Task { await run(c, s) }
    }

    private func run(_ c: LineConnection, _ s: PushReceiverSession) async {
        var step = s.start()
        var why: String?
        var delivered = false
        do {
            while true {
                try await c.send(step.send)
                if step.done { break }
                if let code = step.code { onCode?(code, s.senderName.isEmpty ? "the other device" : s.senderName, c.via) }
                let f = try await c.receive(timeout: s.timeout)
                step = s.handle(f)
                if step.askConfirm {
                    // Decrypted, not delivered: the user types the code the sending device shows (3 tries, 3 minutes).
                    let deadline = Date().addingTimeInterval(s.timeout)
                    var wrong = false
                    while step.askConfirm {
                        onConfirm?(s.senderName.isEmpty ? "the other device" : s.senderName, c.via, c.peer, step.triesLeft ?? 0, wrong)
                        switch await waitConfirm(until: deadline) {
                        case .code(let t): step = s.confirm(t)
                        case .cancel: step = s.rejectConfirm(timedOut: false)
                        case .timeout: step = s.rejectConfirm(timedOut: true)
                        }
                        wrong = true
                    }
                }
                if let p = step.payload {
                    try? await c.send(step.send)
                    delivered = true
                    onPayload?(p, s.senderName, c.via, c.peer)
                    break
                }
                if step.done { why = step.error; try? await c.send(step.send); break }
            }
        } catch {
            why = error.localizedDescription
        }
        await c.close()
        if s.revealedKey && !delivered {
            failed += 1
            if failed >= Push.maxFailedSessions { onTooMany?() }
        }
        resumeConfirm(.cancel)
        guard current === c else { return } // cancelled by the user
        current = nil
        session = nil
        // Before a code was shown it was a probe, a stray connection or an old QR code: nothing to tell the user.
        onEnded?(s.code != nil ? why : nil)
    }
}

/// A device advertising `_resproxy._tcp` on the local network.
struct LanTarget: Identifiable, Hashable {
    var id: String { name }
    let name: String
    let platform: String
    let endpoint: NWEndpoint
}

/// Finds receivers on the local network while the Push page is open.
@MainActor
final class LanPushBrowser: ObservableObject {
    @Published var targets: [LanTarget] = []
    @Published var error: String?
    private var browser: NWBrowser?

    func start() {
        guard browser == nil else { return }
        PushNet.warmUp()
        let params = NWParameters.tcp
        params.includePeerToPeer = true
        let b = NWBrowser(for: .bonjourWithTXTRecord(type: Push.serviceType, domain: nil), using: params)
        b.browseResultsChangedHandler = { [weak self] results, _ in
            let list: [LanTarget] = results.compactMap { r in
                guard case .service(let name, _, _, _) = r.endpoint else { return nil }
                var platform = ""
                if case .bonjour(let txt) = r.metadata { platform = txt["platform"] ?? "" }
                return LanTarget(name: name, platform: platform, endpoint: r.endpoint)
            }
            Task { @MainActor in self?.targets = list.sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending } }
        }
        b.stateUpdateHandler = { [weak self] st in
            Task { @MainActor in
                switch st {
                case .failed(let e), .waiting(let e): self?.error = NWChannel.describe(e)
                case .ready: self?.error = nil
                default: break
                }
            }
        }
        browser = b
        b.start(queue: .main)
    }

    func stop() { browser?.cancel(); browser = nil }
}

/// The sending side of one session, over the LAN or Bluetooth: connect, exchange keys, wait for the code the user
/// types, then send. A scanned QR code needs no code: connect (its addresses, then Bluetooth) and send.
@MainActor
final class LanPushSend: ObservableObject {
    /// `confirming`: the data went out; the receiver's user types this code there.
    enum Phase: Equatable { case idle, connecting, needCode, sending, confirming(String), sent, failed(String) }
    enum Target { case lan(LanTarget), ble(BleTarget), qr(PushQrLink) }
    @Published var phase = Phase.idle
    private(set) var targetName = ""
    private var conn: LineConnection?
    private var session: PushSenderSession?

    func start(_ t: Target, payload: Data, from name: String, ble: BlePushBrowser) {
        cancel(quiet: true)
        phase = .connecting
        var qr: PushQrLink?
        switch t {
        case .lan(let l): targetName = l.name
        case .ble(let b): targetName = b.name
        case .qr(let q): targetName = q.name.isEmpty ? "the other device" : q.name; qr = q
        }
        let s = PushSenderSession(name: name, payload: payload, qr: qr)
        session = s
        Task {
            var c: LineConnection?
            do {
                let conn = try await self.connect(t, ble: ble)
                c = conn
                guard session === s else { conn.channel.cancel(); return }
                self.conn = conn
                while true {
                    let step = s.handle(try await conn.receive(timeout: s.timeout))
                    try await conn.send(step.send)
                    if let e = step.error { throw PushNetError(e) }
                    if step.code != nil { break }
                    if qr != nil { break }
                }
                guard self.conn === conn else { return }
                if qr != nil {
                    phase = .sending
                    let res = s.handle(try await conn.receive(timeout: 180))
                    await conn.close(after: res.send)
                    if let e = res.error { fail(conn, e); return }
                    guard self.conn === conn else { return }
                    phase = .sent
                    self.conn = nil; session = nil
                } else {
                    phase = .needCode
                }
            } catch {
                if let c { fail(c, error.localizedDescription) } else if session === s { session = nil; phase = .failed(error.localizedDescription) }
            }
        }
    }

    private func connect(_ t: Target, ble: BlePushBrowser) async throws -> LineConnection {
        switch t {
        case .lan(let l):
            let c = LineConnection(NWChannel(NWConnection(to: l.endpoint, using: PushNet.parameters())), via: "LAN")
            try await c.start()
            return c
        case .ble(let b):
            return LineConnection(try await ble.open(b), via: "Bluetooth")
        case .qr(let q):
            var why = q.addrs.isEmpty ? "it has no Wi-Fi address" : ""
            for a in q.addrs {
                guard let i = a.lastIndex(of: ":"), let port = NWEndpoint.Port(String(a[a.index(after: i)...])) else { continue }
                let host = String(a[..<i])
                // Only literal addresses: a QR code never makes us look a name up.
                guard IPv4Address(host) != nil || IPv6Address(host) != nil else { continue }
                let c = LineConnection(NWChannel(NWConnection(host: NWEndpoint.Host(host), port: port, using: PushNet.parameters())), via: "LAN")
                do { try await c.start(timeout: 3); return c } catch { why = error.localizedDescription; c.channel.cancel() }
            }
            guard q.ble else {
                throw PushNetError("Can't reach \(targetName) on this network (\(why)). Use the same Wi-Fi, or turn Bluetooth on there and show a new QR code.")
            }
            if let e = ble.unavailable {
                throw PushNetError("Can't reach \(targetName) on this network, and \(e.prefix(1).lowercased() + e.dropFirst())")
            }
            guard let b = await ble.find(id: q.bleId, timeout: 15) else {
                throw PushNetError("\(targetName) isn't on this network or nearby over Bluetooth. Is Accept configs still on there?")
            }
            return LineConnection(try await ble.open(b), via: "Bluetooth")
        }
    }

    /// The code the user typed from the receiver's screen.
    func enter(_ code: String) {
        guard let c = conn, let s = session, phase == .needCode else { return }
        phase = .sending
        Task {
            let step = s.enter(code)
            do {
                try await c.send(step.send)
                if let e = step.error { await c.close(); fail(c, e); return }
                if let cc = step.confirm, conn === c { phase = .confirming(cc) }
                let res = s.handle(try await c.receive(timeout: s.resultTimeout))
                await c.close(after: res.send)
                if let e = res.error { fail(c, e); return }
                guard conn === c else { return }
                phase = .sent
                conn = nil; session = nil
            } catch {
                fail(c, error.localizedDescription)
            }
        }
    }

    private func fail(_ c: LineConnection, _ why: String) {
        guard conn === c || conn == nil else { return }
        Task { await c.close() }
        conn = nil; session = nil
        phase = .failed(why)
    }

    func cancel(quiet: Bool = false) {
        if let c = conn, let s = session { let step = s.cancel(); Task { await c.close(after: step.send) } }
        conn = nil; session = nil
        if !quiet { phase = .idle }
    }
}
