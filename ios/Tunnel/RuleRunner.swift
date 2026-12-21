// Site rules in the tunnel (shared/FORMAT.md → Rules; the relay side is native/wgbridge/cmd/resproxy-helper/rules.go).
// The rule table goes to the bridge as is; each other chain a rule names is built next to the active one with its own
// gate, closed until its exit IP was checked: open when the IP passes (or the chain only warns), closed with a message
// when it doesn't. Rule chains don't rotate: a bad IP stays blocked until the user changes something. Their traffic
// never goes through the active chain instead.

import Foundation
import ResProxyCore

@MainActor
final class RuleRunner {
    private unowned let tc: TunnelController
    private let store = SharedStore.shared
    /// What the bridge runs now (rule table + chain specs); nil = nothing.
    private var builtKey: String?
    private var plan = RulePlan()
    private var checks: [String: Task<Void, Never>] = [:]
    private var states: [String: RuleChainStatus] = [:]
    /// Bumped by `stop()`: an `apply` suspended at an await when the tunnel tore down must not build anything after.
    private var gen = 0

    init(_ tc: TunnelController) { self.tc = tc }

    /// The exit node the rule chains need while the active chain has none.
    var exitNode: String? { plan.exitNode }
    /// Some rule chain rides the active chain's VPN tunnel: rebuild it whenever that tunnel is rebuilt.
    var sharesVpn: Bool { !plan.sharesVpn.isEmpty }

    /// Applies the rules after a settings change or a rebuild of the active chain. `force` rebuilds every rule chain.
    func apply(force: Bool = false) async {
        let g = gen
        let s = store.settings()
        let next = s.rulePlan()
        var specs: [String: [String: Any]] = [:]
        var errors: [String: String] = next.refused
        for c in next.chains {
            do { specs[c.id] = try await spec(c, s, sharesVpn: next.sharesVpn.contains(c.id)) } catch { errors[c.id] = error.localizedDescription }
        }
        let table: [[String: Any]] = next.rules.map { ["match": $0.match, "target": $0.target] }
        let key = keyOf(table, specs, errors)
        guard g == gen, force || key != builtKey else { return }
        let first = builtKey == nil
        plan = next
        builtKey = key
        // The rule chains' exit node while the active chain has none (one exit-node pref per node); none without rules.
        if s.chain.hop(.EXIT) == nil { await tc.tailnet.useExit(next.exitNode ?? "") }
        guard g == gen else { return }
        if next.rules.isEmpty {
            await stop()
            builtKey = key
            return
        }
        if first || force { log.info("rules: \(next.rules.count) rule(s), \(next.chains.count) other chain(s)") } else { log.info("rules changed") }
        do {
            let r = try await Bridge.call("rules", ["rules": table])
            // The relay skips entries it can't parse (the rest applies) and says how many (in the reply or its status).
            var skipped = (r["rulesSkipped"] as? NSNumber)?.intValue
            if skipped == nil { skipped = ((try? await Bridge.call("status"))?["rulesSkipped"] as? NSNumber)?.intValue }
            let n = skipped ?? 0
            if n > 0 { log.warning("rules: \(n) entr\(n == 1 ? "y" : "ies") the relay couldn't read were skipped") }
            tc.update { $0.rulesSkipped = n > 0 ? n : nil }
        } catch { log.warning("rules: \(error.localizedDescription)") }
        // Chains no longer used: stop them. All others are rebuilt (cheap; their IP is checked again).
        for id in states.keys where specs[id] == nil && errors[id] == nil {
            checks[id]?.cancel(); checks[id] = nil
            _ = try? await Bridge.call("ruleChainStop", ["chain": id])
        }
        var nextStates: [String: RuleChainStatus] = [:]
        let names = Dictionary(uniqueKeysWithValues: s.chains.map { ($0.id, $0.name) })
        for (id, why) in errors {
            checks[id]?.cancel(); checks[id] = nil
            _ = try? await Bridge.call("ruleChainStop", ["chain": id])
            var st = RuleChainStatus(id: id, name: names[id] ?? id)
            st.message = why + " — its sites are blocked"
            nextStates[id] = st
            log.warning("rules: chain “\(st.name)”: \(why)")
        }
        for c in next.chains {
            guard var args = specs[c.id] else { continue }
            checks[c.id]?.cancel(); checks[c.id] = nil
            var st = RuleChainStatus(id: c.id, name: c.name)
            args["chain"] = c.id
            guard g == gen else { return }
            do {
                _ = try await Bridge.call("ruleChain", args)
                guard g == gen else { _ = try? await Bridge.call("ruleChainStop", ["chain": c.id]); return }
                st.message = "Checking its IP…"
                let chain = c
                checks[c.id] = Task { [weak self] in await self?.checkLoop(chain) }
            } catch {
                st.message = "Couldn't start: \(error.localizedDescription) — its sites are blocked"
                log.warning("rules: chain “\(c.name)”: \(error.localizedDescription)")
            }
            nextStates[c.id] = st
        }
        guard g == gen else { return }
        states = nextStates
        publish()
    }

    /// Everything off (teardown; the bridge's stop clears its side too).
    func stop() async {
        gen += 1
        checks.values.forEach { $0.cancel() }
        checks = [:]
        if builtKey != nil { _ = try? await Bridge.call("ruleChainStop", ["chain": ""]) }
        builtKey = nil
        plan = RulePlan()
        states = [:]
        tc.update { $0.rulesSkipped = nil }
        publish()
    }

    private func publish() {
        let list = states.values.sorted { $0.name < $1.name }
        tc.update { $0.ruleChains = list.isEmpty ? nil : list }
    }

    private func keyOf(_ table: [[String: Any]], _ specs: [String: [String: Any]], _ errors: [String: String]) -> String {
        let obj: [String: Any] = ["t": table, "s": specs, "e": errors]
        let data = (try? JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys])) ?? Data()
        return String(decoding: data, as: UTF8.self)
    }

    /// The bridge's ruleChain arguments for c. Proxies get a sticky session per place, as the active chain does.
    private func spec(_ c: Chain, _ s: AppSettings, sharesVpn: Bool) async throws -> [String: Any] {
        var hops: [[String: Any]] = []
        for h in c.hops {
            switch h.kind {
            case .EXIT:
                hops.append(["kind": "EXIT", "exitNode": h.exitNode])
            case .VPN:
                if sharesVpn {
                    hops.append(["kind": "VPN"]) // the active chain's tunnel
                } else {
                    var v = s
                    v.chainEnabled = true
                    v.vpnExit = h.vpn
                    let (_, cfg) = try await tc.resolveVpn(v)
                    hops.append(["kind": "VPN", "wg": cfg])
                }
            case .PROXY:
                var v = s
                v.provider = h.provider; v.proxyType = h.proxyType; v.proxyId = h.proxyId; v.location = h.location
                guard let acc = store.account(h.provider), acc.ready(h.proxyType) else {
                    throw UserError("No \(h.provider.label) \(h.proxyType.shortLabel) account or proxy")
                }
                if h.proxyType == .RESIDENTIAL && v.connection.sticky {
                    v = v.restoreSession()
                    if v.sessionId.isEmpty {
                        // A new session for this place, remembered like the active chain's (so its IP stays).
                        v = v.withSession(Presets.newSessionId())
                        let sessions = v.sessions
                        store.updateSettings(notify: false) { $0.sessions = sessions }
                    }
                }
                hops.append(["kind": "PROXY", "proxy": Bridge.endpointJSON(try tc.endpoint(Profile(account: acc, settings: v)))])
            }
        }
        var args: [String: Any] = ["hops": hops, "shareVpn": sharesVpn]
        let dns = s.dnsAddresses(c)
        if !dns.isEmpty { args["dns"] = dns }
        return args
    }

    /// Checks the chain's exit IP until it has a verdict; the gate opens if it passes or the chain only warns.
    private func checkLoop(_ c: Chain) async {
        while !Task.isCancelled {
            let s = store.settings()
            let warnOnly = c.warnOnly
            var st = states[c.id] ?? RuleChainStatus(id: c.id, name: c.name)
            do {
                let ip = try await exitIp(c.id)
                if Task.isCancelled { return }
                st.exitIp = ip
                let report = await tc.check(ip, force: false)
                if Task.isCancelled { return }
                st.verdict = report.verdict
                let passed = report.verdict != .UNKNOWN && report.verdict.severity < s.rotateThreshold.severity
                if passed || warnOnly || !s.recheckOnConnect {
                    st.open = true
                    st.message = passed || !s.recheckOnConnect ? nil
                        : (report.verdict == .UNKNOWN ? "No reputation source answered" : "IP is \(report.verdict.word)") + " (warn only)"
                    _ = try? await Bridge.call("ruleGate", ["chain": c.id, "open": true])
                    log.info("rules: chain “\(c.name)” exit IP \(ip) \(report.verdict.rawValue): traffic allowed")
                    finish(st)
                    return
                }
                st.open = false
                if report.verdict == .UNKNOWN {
                    st.message = "No reputation source answered — its sites are blocked, retrying"
                } else {
                    // No rotation for rule chains: blocked until the user changes the chain (New IP works on the active one).
                    st.message = "IP \(ip) is \(report.verdict.word) — its sites are blocked. Make it the active chain to get a new IP."
                    log.info("rules: chain “\(c.name)” exit IP \(ip) is \(report.verdict.word): blocked")
                    finish(st)
                    return
                }
            } catch {
                if Task.isCancelled { return }
                if warnOnly {
                    st.open = true
                    st.message = "Couldn't check the IP (\(error.localizedDescription))"
                    _ = try? await Bridge.call("ruleGate", ["chain": c.id, "open": true])
                    finish(st)
                    return
                }
                st.open = false
                st.message = "Couldn't check the IP (\(error.localizedDescription)) — its sites are blocked, retrying"
            }
            finish(st)
            try? await Task.sleep(nanoseconds: 60_000_000_000)
        }
    }

    private func finish(_ st: RuleChainStatus) {
        guard states[st.id] != nil else { return }
        states[st.id] = st
        publish()
    }

    private func exitIp(_ id: String) async throws -> String {
        var last: Error = UserError("no answer")
        for url in Reputation.ipEcho {
            do {
                var a: [String: Any] = ["url": url, "method": "GET", "headers": [String: String](), "chain": id]
                a["proxy"] = false
                let out = try await Bridge.call("fetch", a)
                let status = out["status"] as? Int ?? 0
                guard (200..<300).contains(status) else { throw UserError("HTTP \(status)") }
                let ip = Reputation.parseEcho(out["body"] as? String ?? "")
                if !ip.isEmpty { return ip }
            } catch {
                last = error
            }
        }
        throw UserError("Could not determine exit IP: \(last.localizedDescription)")
    }
}
