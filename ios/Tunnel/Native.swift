// Swift side of the native pieces: the Go bridge (relay, gate, upstream, WireGuard — the same helper the Chrome
// extension uses, see native/wgbridge/cmd/resproxy-helper/bridge_ios.go) and hev-socks5-tunnel (TUN → SOCKS5).

import Foundation
import ResProxyCore

struct BridgeError: LocalizedError {
    var message: String
    /// "auth" (proxy rejected the login), "refused" (the proxy answered but couldn't reach the target: SOCKS5 reply 1–8 or
    /// HTTP 5xx on CONNECT; for the probe that means a dead sticky exit node), "vpn" (WireGuard setup failed), "net",
    /// "nxdomain" or "".
    var code: String
    var errorDescription: String? { message }
}

enum Bridge {
    private static let queue = DispatchQueue(label: "dev.resproxy.bridge", qos: .userInitiated, attributes: .concurrent)
    /// Gate open / close run one after another in the order they were issued: on the concurrent queue a close and an
    /// open sent together could land in either order (audit A7).
    private static let gateQueue = DispatchQueue(label: "dev.resproxy.bridge.gate", qos: .userInitiated)

    /// Runs one helper command off the main thread. Throws BridgeError when the reply has ok:false.
    static func call(_ cmd: String, _ args: [String: Any] = [:]) async throws -> [String: Any] {
        // "id" and "cmd" are the envelope's: an argument named so would be overwritten (it was: every exit node and rule
        // chain id arrived as 0).
        assert(args["id"] == nil && args["cmd"] == nil, "Bridge.call: argument named id / cmd")
        var req = args
        req["cmd"] = cmd
        req["id"] = 0
        let data = try JSONSerialization.data(withJSONObject: req)
        let text = String(data: data, encoding: .utf8)!
        let reply: [String: Any] = await withCheckedContinuation { cont in
            (cmd == "gate" || cmd == "ruleGate" ? gateQueue : queue).async {
                let out = text.withCString { ResProxyCall(UnsafeMutablePointer(mutating: $0)) }
                defer { ResProxyFree(out) }
                let s = out.map { String(cString: $0) } ?? "{}"
                let obj = (try? JSONSerialization.jsonObject(with: Data(s.utf8))) as? [String: Any] ?? ["ok": false, "error": "bad reply"]
                cont.resume(returning: obj)
            }
        }
        if reply["ok"] as? Bool == true { return reply }
        throw BridgeError(message: reply["error"] as? String ?? "failed", code: reply["code"] as? String ?? "")
    }

    static func endpointJSON(_ e: Endpoint) -> [String: Any] {
        ["host": e.host, "port": e.port, "protocol": e.protocol.rawValue, "username": e.username, "password": e.password]
    }

    /// Direct (outside the tunnel) or through the exit IP (`proxy`), never gated.
    static func fetch(_ r: HTTPRequest, proxy: Bool = false) async throws -> HTTPResponse {
        var a: [String: Any] = ["url": r.url, "method": r.method, "headers": r.headers, "proxy": proxy]
        if let b = r.body { a["body"] = b }
        let out = try await call("fetch", a)
        return HTTPResponse(status: out["status"] as? Int ?? 0, body: out["body"] as? String ?? "")
    }

    static func lookupA(_ name: String) async throws -> [String] {
        do {
            return try await call("lookup", ["name": name])["addrs"] as? [String] ?? []
        } catch let e as BridgeError where e.code == "nxdomain" {
            return []
        }
    }

    static func ping(_ targets: [String]) async -> [String: Int] {
        guard let out = try? await call("ping", ["targets": targets]), let r = out["results"] as? [String: Any] else { return [:] }
        var res: [String: Int] = [:]
        for (k, v) in r { if let ms = v as? Int { res[k] = ms } }
        return res
    }
}

/// hev-socks5-tunnel running on the utun descriptor, sending every TCP connection to the relay's SOCKS5 port.
/// Keep it running across upstream rebuilds: its fake-IP DNS table lives inside it and starts over on every restart.
/// Each start takes the next slice of the fake-IP range (`FakeIp.slices`), so addresses apps still have cached from
/// the previous run aren't in the new table: hev hands them to the relay as plain IPs, which refuses them at once
/// (the app looks the name up again), instead of the new table sending them to whichever site now has that address
/// (a TLS warning on every site for a minute after each reconnect).
final class Hev {
    static let tunV4 = "198.18.0.1"
    static let tunV6 = "fc00::1"
    static let mapDns = "198.18.0.2"
    static let mtu = 1500

    private var thread: Thread?
    /// Guards `gen` / `isRunning`: hev's thread clears them when it ends.
    private let lock = NSLock()
    private var gen = 0
    private var isRunning = false
    var running: Bool { lock.withLock { isRunning } }
    /// The relay port this instance was started with (0 when stopped).
    private(set) var socksPort = 0
    /// Started and not stopped by us, but its thread has ended: hev itself is broken.
    var died: Bool { thread != nil && !running }
    /// Signalled by the current start's thread when it ends (one per start: a late thread can't signal the next one).
    private var done = DispatchSemaphore(value: 0)

    /// YAML single-quoted scalar.
    static func q(_ s: String) -> String { "'" + s.replacingOccurrences(of: "'", with: "''") + "'" }

    static func config(port: Int, user: String, pass: String, fakeNet: (String, String)) -> String {
        """
        tunnel:
          mtu: \(mtu)
          ipv4: \(tunV4)
          ipv6: \(q(tunV6))
        socks5:
          address: '127.0.0.1'
          port: \(port)
          udp: 'udp'
          username: \(q(user))
          password: \(q(pass))
        mapdns:
          address: \(mapDns)
          port: 53
          network: \(fakeNet.0)
          netmask: \(fakeNet.1)
          cache-size: \(FakeIp.cacheSize)
        misc:
          task-stack-size: 81920
          connect-timeout: 10000
          log-level: warn

        """
    }

    func start(fd: Int32, socksPort: Int, user: String, pass: String) {
        stop()
        let slice = FakeIp.slices[SharedStore.shared.nextFakeIpSlice()]
        let cfg = Array(Hev.config(port: socksPort, user: user, pass: pass, fakeNet: slice).utf8)
        let sem = DispatchSemaphore(value: 0)
        done = sem
        let mine: Int = lock.withLock { gen += 1; isRunning = true; return gen }
        self.socksPort = socksPort
        let t = Thread { [weak self] in
            _ = cfg.withUnsafeBufferPointer { hev_socks5_tunnel_main_from_str($0.baseAddress, UInt32(cfg.count), fd) }
            // Only this start's own state: a thread that outlived stop() mustn't make the next hev look dead.
            if let self { self.lock.withLock { if self.gen == mine { self.isRunning = false } } }
            sem.signal()
        }
        t.name = "hev-socks5-tunnel"
        t.stackSize = 1 << 20
        thread = t
        t.start()
    }

    func stop() {
        guard thread != nil else { return }
        // Not when its thread already ended: hev remembers the request and ends the next start with it at once, and the
        // one after that, so a broken engine could never be started again.
        if running {
            hev_socks5_tunnel_quit()
            if done.wait(timeout: .now() + 3) == .timedOut {
                log.warning("hev didn't stop within 3 s")
            }
        }
        lock.withLock { gen += 1; isRunning = false }
        thread = nil
        socksPort = 0
    }

    /// (down, up) bytes as apps see them, since hev started.
    func stats() -> (down: Int64, up: Int64) {
        guard running else { return (0, 0) }
        var txp = 0, txb = 0, rxp = 0, rxb = 0
        hev_socks5_tunnel_stats(&txp, &txb, &rxp, &rxb)
        // hev counts from its own side of the TUN: tx = read from it (apps' upload), rx = written to it (download).
        return (Int64(rxb), Int64(txb))
    }
}
