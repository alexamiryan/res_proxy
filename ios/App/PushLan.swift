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

/// One JSON frame per line over a TCP connection, each read with a timeout.
final class LineConnection: @unchecked Sendable {
    let conn: NWConnection
    private let queue = DispatchQueue(label: "dev.resproxy.push.conn")
    private var buffer = Data()
    private var timedOut = false
    /// Payload frames are base64 of at most 1 MiB plus the tag.
    static let maxLine = 2 << 20

    init(_ c: NWConnection) { conn = c }

    /// Waits until the connection is ready (outgoing ones) or fails.
    func start(timeout: TimeInterval = 15) async throws {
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

    func send(_ f: PushFrame) async throws {
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            conn.send(content: f.line(), completion: .contentProcessed { e in
                if let e { cont.resume(throwing: PushNetError(Self.describe(e))) } else { cont.resume() }
            })
        }
    }

    /// The next frame (nil: a line that isn't one). Throws when the connection ends or `timeout` passes.
    func receive(timeout: TimeInterval) async throws -> PushFrame? {
        let timer = DispatchWorkItem { [weak self] in self?.timedOut = true; self?.conn.cancel() }
        queue.asyncAfter(deadline: .now() + timeout, execute: timer)
        defer { timer.cancel() }
        while true {
            if let i = buffer.firstIndex(of: 10) {
                let line = buffer[buffer.startIndex..<i]
                buffer.removeSubrange(buffer.startIndex...i)
                return PushFrame.parse(Data(line))
            }
            guard buffer.count <= Self.maxLine else { throw PushNetError("The other device sent too much") }
            let chunk: Data = try await withCheckedThrowingContinuation { cont in
                conn.receive(minimumIncompleteLength: 1, maximumLength: 256 * 1024) { [weak self] data, _, complete, err in
                    if let data, !data.isEmpty { cont.resume(returning: data); return }
                    if self?.timedOut == true { cont.resume(throwing: PushNetError("The other device stopped answering")); return }
                    if let err { cont.resume(throwing: PushNetError(Self.describe(err))); return }
                    cont.resume(throwing: PushNetError(complete ? "The other device closed the connection" : "Connection lost"))
                }
            }
            buffer.append(chunk)
        }
    }

    func send(_ frames: [PushFrame]) async throws { for f in frames { try await send(f) } }

    /// Sends what's left (an error or cancel), then closes.
    func close(after frames: [PushFrame] = []) async {
        for f in frames { try? await send(f) }
        conn.cancel()
    }
}

/// The receiving side: listens on TCP 47332 (any free port if that's taken) and advertises `_resproxy._tcp` while
/// "Accept configs" is on and the app is in the foreground. One session at a time.
@MainActor
final class LanPushReceiver {
    /// The session's code and the sender's name (from its commit, not trusted): show "Enter this code on …".
    var onCode: ((String, String) -> Void)?
    /// The decrypted payload (still to be decoded) and the sender's name.
    var onPayload: ((Data, String) -> Void)?
    /// A session ended without a payload (why), or nil when the code dialog should just close.
    var onEnded: ((String?) -> Void)?
    /// The listener failed (e.g. Local Network access off).
    var onError: ((String?) -> Void)?
    /// Too many sessions got our key without delivering anything (someone guessing the code): close the window.
    var onTooMany: (() -> Void)?
    /// Such sessions since `start`.
    private var failed = 0

    private var listener: NWListener?
    private var current: LineConnection?
    private var session: PushReceiverSession?
    private var name = ""
    /// Our own advert's name as registered (the sender's list leaves it out).
    private(set) var ownServiceName: String?
    var running: Bool { listener != nil }

    func start(name: String) {
        guard listener == nil else { return }
        self.name = name
        failed = 0
        listen(port: NWEndpoint.Port(rawValue: Push.port)!)
    }

    private func listen(port: NWEndpoint.Port) {
        let params = NWParameters.tcp
        params.allowLocalEndpointReuse = true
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
                    // 47332 taken (another app or install): any free port, Bonjour carries it.
                    if port != .any { self.listen(port: .any) } else { self.onError?(LineConnection.describe(e)) }
                case .waiting(let e):
                    self.onError?(LineConnection.describe(e))
                case .ready:
                    self.onError?(nil)
                default: break
                }
            }
        }
        l.newConnectionHandler = { [weak self] c in
            Task { @MainActor in self?.accept(c) }
        }
        listener = l
        l.start(queue: .main)
    }

    func stop() {
        listener?.cancel(); listener = nil
        ownServiceName = nil
        cancelSession()
    }

    /// The user closed the code dialog.
    func cancelSession() {
        if let c = current { Task { await c.close(after: [.cancel]) } }
        current = nil
        session = nil
    }

    private func accept(_ nc: NWConnection) {
        guard current == nil else {
            // One session at a time.
            let busy = LineConnection(nc)
            nc.start(queue: .global())
            Task { await busy.close(after: [.error("busy: another device is sending")]) }
            return
        }
        let c = LineConnection(nc)
        let s = PushReceiverSession(name: name, platform: "ios")
        current = c
        session = s
        nc.start(queue: DispatchQueue(label: "dev.resproxy.push.in"))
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
                if let code = step.code { onCode?(code, s.senderName.isEmpty ? "the other device" : s.senderName) }
                let f = try await c.receive(timeout: s.timeout)
                step = s.handle(f)
                if let p = step.payload {
                    try? await c.send(step.send)
                    delivered = true
                    onPayload?(p, s.senderName)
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
        guard current === c else { return } // cancelled by the user
        current = nil
        session = nil
        // Before a code was shown it was a probe or a stray connection: nothing to tell the user.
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
        let b = NWBrowser(for: .bonjourWithTXTRecord(type: Push.serviceType, domain: nil), using: .tcp)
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
                case .failed(let e), .waiting(let e): self?.error = LineConnection.describe(e)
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

/// The sending side of one LAN session: connect, exchange keys, wait for the code the user types, then send.
@MainActor
final class LanPushSend: ObservableObject {
    enum Phase: Equatable { case idle, connecting, needCode, sending, sent, failed(String) }
    @Published var phase = Phase.idle
    private(set) var target: LanTarget?
    private var conn: LineConnection?
    private var session: PushSenderSession?

    func start(_ t: LanTarget, payload: Data, from name: String) {
        cancel(quiet: true)
        target = t
        phase = .connecting
        let c = LineConnection(NWConnection(to: t.endpoint, using: .tcp))
        let s = PushSenderSession(name: name, payload: payload)
        conn = c; session = s
        Task {
            do {
                try await c.start()
                while true {
                    let step = s.handle(try await c.receive(timeout: s.timeout))
                    try await c.send(step.send)
                    if let e = step.error { throw PushNetError(e) }
                    if step.code != nil { break }
                }
                guard conn === c else { return }
                phase = .needCode
            } catch {
                fail(c, error.localizedDescription)
            }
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
        guard conn === c else { return }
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
