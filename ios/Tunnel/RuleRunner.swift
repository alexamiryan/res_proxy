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
    /// What decides a rule chain's verdict (threshold, checks on / off, each chain's Block / Warn only) when its IP was
    /// last checked: a change checks again, without rebuilding the chains.
    private var builtDecision = ""
    /// Which check of a chain may write its state and open its gate (the latest one started for it).
    private var attempt: [String: Int] = [:]
    private var attemptSeq = 0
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
        let decision = "\(s.rotateThreshold.rawValue)|\(s.recheckOnConnect)|" + next.chains.map { "\($0.id):\($0.warnOnly)" }.joined(separator: ",")
        guard g == gen else { return }
        if !force && key == builtKey {
            if decision != builtDecision {
                builtDecision = decision
                plan = next
                await recheck(next.chains, g)
            }
            return
        }
        builtDecision = decision
        let first = builtKey == nil
        plan = next
        builtKey = key
        // The rule chains' exit node while the active chain has none (one exit-node pref per node); none without rules.
        if s.chain.hop(.EXIT) == nil { await tc.tailnet.useExit(next.exitNode ?? "") }
        guard g == gen else { return }
        if next.rules.isEmpty {
            await stop()
            builtKey = key
            builtDecision = decision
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
        for id in Array(states.keys) where specs[id] == nil && errors[id] == nil {
            checks[id]?.cancel(); checks[id] = nil; attempt[id] = nil
            states[id] = nil
            _ = try? await Bridge.call("ruleChainStop", ["chain": id])
        }
        // Every state is in `states` before its check starts: a check that finished while the next chain was still
        // starting found no entry (or one that was replaced afterwards) and its chain stayed on "Checking its IP…".
        let names = Dictionary(uniqueKeysWithValues: s.chains.map { ($0.id, $0.name) })
        for (id, why) in errors {
            checks[id]?.cancel(); checks[id] = nil; attempt[id] = nil
            _ = try? await Bridge.call("ruleChainStop", ["chain": id])
            var st = RuleChainStatus(id: id, name: names[id] ?? id)
            st.message = why + " — its sites are blocked"
            states[id] = st
            log.warning("rules: chain “\(st.name)”: \(why)")
        }
        for c in next.chains {
            guard var args = specs[c.id] else { continue }
            checks[c.id]?.cancel(); checks[c.id] = nil; attempt[c.id] = nil
            var st = RuleChainStatus(id: c.id, name: c.name)
            args["chain"] = c.id
            guard g == gen else { return }
            do {
                _ = try await Bridge.call("ruleChain", args)
                guard g == gen else { _ = try? await Bridge.call("ruleChainStop", ["chain": c.id]); return }
                st.message = "Checking its IP…"
                states[c.id] = st
                startCheck(c)
            } catch {
                st.message = "Couldn't start: \(error.localizedDescription) — its sites are blocked"
                log.warning("rules: chain “\(c.name)”: \(error.localizedDescription)")
                states[c.id] = st
            }
        }
        guard g == gen else { return }
        publish()
    }

    private func startCheck(_ c: Chain) {
        checks[c.id]?.cancel()
        attemptSeq += 1
        let a = attemptSeq
        attempt[c.id] = a
        checks[c.id] = Task { [weak self] in await self?.checkLoop(c, a) }
    }

    /// The threshold, checks on / off or a chain's Block / Warn only changed: the running rule chains' IPs are judged
    /// again (their gates closed meanwhile; reports are cached, so it is quick). Chains and sessions stay as they are.
    private func recheck(_ chains: [Chain], _ g: Int) async {
        log.info("rules: IP check settings changed, re-checking")
        for c in chains where checks[c.id] != nil {
            guard var st = states[c.id] else { continue }
            checks[c.id]?.cancel(); attempt[c.id] = nil
            _ = try? await Bridge.call("ruleGate", ["chain": c.id, "open": false])
            guard g == gen else { return }
            st.open = false
            st.message = "Checking its IP…"
            states[c.id] = st
            startCheck(c)
        }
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
        attempt = [:]
        builtDecision = ""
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
                    // This place's session, remembered like the active chain's (so its IP stays). Decided against the
                    // settings as they are now and saved only when the place had none: writing the map of an old
                    // copy dropped the other places' sessions, and every apply then made new ones.
                    let place = [v.sessionKey: v.effectiveLifetime]
                    var cur = store.settings()
                    var ids = cur.placeSessions(place) { Presets.newSessionId() }
                    if cur.sessions != store.settings().sessions {
                        store.updateSettings(notify: false) { ids = $0.placeSessions(place) { Presets.newSessionId() } }
                    }
                    v.sessionId = ids[v.sessionKey] ?? ""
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
    private func checkLoop(_ c: Chain, _ a: Int) async {
        while !Task.isCancelled {
            let s = store.settings()
            let warnOnly = c.warnOnly
            var st = states[c.id] ?? RuleChainStatus(id: c.id, name: c.name)
            do {
                let ip = try await exitIp(c.id)
                if Task.isCancelled { return }
                st.exitIp = ip
                let report = await tc.check(ip, force: false)
                if Task.isCancelled || attempt[c.id] != a { return }
                st.verdict = report.verdict
                let passed = report.verdict != .UNKNOWN && report.verdict.severity < s.rotateThreshold.severity
                if passed || warnOnly || !s.recheckOnConnect {
                    st.open = true
                    st.message = passed || !s.recheckOnConnect ? nil
                        : (report.verdict == .UNKNOWN ? "No reputation source answered" : "IP is \(report.verdict.word)") + " (warn only)"
                    _ = try? await Bridge.call("ruleGate", ["chain": c.id, "open": true])
                    log.info("rules: chain “\(c.name)” exit IP \(ip) \(report.verdict.rawValue): traffic allowed")
                    finish(st, a)
                    return
                }
                st.open = false
                if report.verdict == .UNKNOWN {
                    st.message = "No reputation source answered — its sites are blocked, retrying"
                } else {
                    // No rotation for rule chains: blocked until the user changes the chain (New IP works on the active one).
                    st.message = "IP \(ip) is \(report.verdict.word) — its sites are blocked. Make it the active chain to get a new IP."
                    log.info("rules: chain “\(c.name)” exit IP \(ip) is \(report.verdict.word): blocked")
                    finish(st, a)
                    return
                }
            } catch {
                if Task.isCancelled || attempt[c.id] != a { return }
                if warnOnly {
                    st.open = true
                    st.message = "Couldn't check the IP (\(error.localizedDescription))"
                    _ = try? await Bridge.call("ruleGate", ["chain": c.id, "open": true])
                    finish(st, a)
                    return
                }
                st.open = false
                st.message = "Couldn't check the IP (\(error.localizedDescription)) — its sites are blocked, retrying"
            }
            finish(st, a)
            try? await Task.sleep(nanoseconds: 60_000_000_000)
        }
    }

    private func finish(_ st: RuleChainStatus, _ a: Int) {
        // Only the chain's latest check: one from an earlier build (or before a re-check) must not replace its state.
        guard attempt[st.id] == a, states[st.id] != nil else { return }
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
