// Site rules in the tunnel (shared/FORMAT.md → Rules; the relay side is native/wgbridge/cmd/resproxy-helper/rules.go).
// The rule table goes to the bridge as is; each other chain a rule names is built next to the active one with its own
// gate, closed until its exit IP was checked: open when the IP passes (or the chain only warns), closed with a message
// when it doesn't. Rule chains don't rotate: a bad IP stays blocked until the user changes something or the provider
// changes it. A chain stays watched after its check: one that stops answering is rebuilt, another exit IP is checked
// again. Their traffic never goes through the active chain instead.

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
    /// What `builtKey` was made of, so a chain that starts on a retry updates it (stability review S7: a failed start
    /// was cached as done, and an unchanged apply never tried again).
    private var builtTable: [[String: Any]] = []
    private var builtSpecs: [String: [String: Any]] = [:]
    private var builtErrors: [String: String] = [:]
    /// Chains whose build or start failed for a reason that may pass (network, bridge): tried again with backoff.
    private var retries: [String: Task<Void, Never>] = [:]
    private var retryCount: [String: Int] = [:]
    /// The sticky session each chain was last built with.
    private var builtSession: [String: String] = [:]
    /// One `apply` at a time: the slower of two could otherwise end with the older settings in place.
    private let lock = AsyncLock()
    /// Bumped by `lookSoon`.
    private var lookSeq = 0
    private static let watchEvery: TimeInterval = 120
    private static let confirmAfter: TimeInterval = 10

    init(_ tc: TunnelController) { self.tc = tc }

    /// The exit node the rule chains need while the active chain has none.
    var exitNode: String? { plan.exitNode }
    /// Some rule chain rides the active chain's VPN tunnel: rebuild it whenever that tunnel is rebuilt.
    var sharesVpn: Bool { !plan.sharesVpn.isEmpty }

    /// Applies the rules after a settings change or a rebuild of the active chain. `force` rebuilds every rule chain.
    func apply(force: Bool = false) async {
        let g = gen
        await lock.run {
            guard g == gen else { return }
            await applyLocked(force: force, g)
        }
    }

    /// The network changed or the active chain was repaired: look at the rule chains now instead of at the next turn.
    func lookSoon() { lookSeq += 1 }

    private func applyLocked(force: Bool, _ g: Int) async {
        let s = store.settings()
        let next = s.rulePlan()
        var specs: [String: [String: Any]] = [:]
        var errors: [String: String] = next.refused
        var permanent = Set<String>()
        for c in next.chains {
            do { specs[c.id] = try await spec(c, s, sharesVpn: next.sharesVpn.contains(c.id)) } catch {
                errors[c.id] = error.localizedDescription
                if error is RuleConfigError { permanent.insert(c.id) }
            }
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
        // A retry in flight finishes (or gives up) before anything is rebuilt: one landing after this apply's
        // `ruleChain` would run a chain from the old settings and rewrite `builtKey` with the old table.
        let pending = Array(retries.values)
        pending.forEach { $0.cancel() }; retries = [:]; retryCount = [:]
        for t in pending { await t.value }
        guard g == gen else { return }
        let first = builtKey == nil
        plan = next
        builtKey = key
        builtTable = table; builtSpecs = specs; builtErrors = errors
        // The rule chains' exit node while the active chain has none (one exit-node pref per node); none without rules.
        if s.chain.hop(.EXIT) == nil { await tc.tailnet.useExit(next.exitNode ?? "") }
        guard g == gen else { return }
        if next.rules.isEmpty {
            await clear()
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
            // Refused by the plan or a missing account: only a settings change helps. Anything else may pass.
            if next.refused[id] == nil && !permanent.contains(id), let c = next.chains.first(where: { $0.id == id }) { scheduleRetry(c, g) }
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
                st.message = "Couldn't start: \(error.localizedDescription) — its sites are blocked, retrying"
                log.warning("rules: chain “\(c.name)”: \(error.localizedDescription)")
                states[c.id] = st
                scheduleRetry(c, g)
            }
        }
        guard g == gen else { return }
        publish()
    }

    /// Tries a failed chain again after 5 s, 10 s, … 2 min (ResProxyCore `Backoff`), until it starts, the rules change
    /// (apply cancels it) or the tunnel stops. Its sites stay blocked meanwhile (the relay refuses a chain not built).
    private func scheduleRetry(_ c: Chain, _ g: Int) {
        retries[c.id]?.cancel()
        let n = retryCount[c.id, default: 0]
        retryCount[c.id] = n + 1
        let delay = Backoff.delay(attempt: n)
        retries[c.id] = Task { [weak self] in
            try? await Task.sleep(nanoseconds: UInt64(delay * 1_000_000_000))
            guard let self, !Task.isCancelled, g == self.gen else { return }
            await self.retryChain(c.id, g)
        }
    }

    private func retryChain(_ id: String, _ g: Int) async {
        let s = store.settings()
        let next = s.rulePlan()
        // Only while the built plan still wants this chain; a changed plan goes through apply.
        guard let c = next.chains.first(where: { $0.id == id }), plan.chains.contains(where: { $0.id == id }) else { return }
        var st = RuleChainStatus(id: c.id, name: c.name)
        do {
            var args = try await spec(c, s, sharesVpn: next.sharesVpn.contains(c.id))
            guard g == gen, !Task.isCancelled, retries[id] != nil else { return }
            let built = args
            args["chain"] = c.id
            _ = try await Bridge.call("ruleChain", args)
            guard g == gen else { _ = try? await Bridge.call("ruleChainStop", ["chain": c.id]); return }
            // An apply cancelled this retry meanwhile: it rebuilds (or stops) this chain itself, from its settings.
            guard !Task.isCancelled else { return }
            log.info("rules: chain “\(c.name)” started on retry")
            // The backoff ends only when the chain works (checkLoop): one that starts but carries nothing keeps it.
            retries[id] = nil
            builtSpecs[id] = built; builtErrors[id] = nil
            builtKey = keyOf(builtTable, builtSpecs, builtErrors)
            st.message = "Checking its IP…"
            states[id] = st
            startCheck(c)
        } catch {
            guard g == gen, !Task.isCancelled else { return }
            st.message = "Couldn't start: \(error.localizedDescription) — its sites are blocked, retrying"
            states[id] = st
            if error is RuleConfigError { retries[id] = nil } else { scheduleRetry(c, g) }
        }
        publish()
    }

    private func startCheck(_ c: Chain) {
        checks[c.id]?.cancel()
        attemptSeq += 1
        let a = attemptSeq
        attempt[c.id] = a
        let g = gen
        checks[c.id] = Task { [weak self] in await self?.checkLoop(c, a, g) }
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
        await clear()
    }

    private func clear() async {
        checks.values.forEach { $0.cancel() }
        checks = [:]
        retries.values.forEach { $0.cancel() }
        retries = [:]; retryCount = [:]
        builtTable = []; builtSpecs = [:]; builtErrors = [:]; builtSession = [:]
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
                    throw RuleConfigError(message: "No \(h.provider.label) \(h.proxyType.shortLabel) account or proxy")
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
                    builtSession[c.id] = v.sessionId
                }
                hops.append(["kind": "PROXY", "proxy": Bridge.endpointJSON(try tc.endpoint(Profile(account: acc, settings: v)))])
            }
        }
        var args: [String: Any] = ["hops": hops, "shareVpn": sharesVpn]
        let dns = s.dnsAddresses(c)
        if !dns.isEmpty { args["dns"] = dns }
        return args
    }

    /// Checks the chain's exit IP (the gate opens if it passes or the chain only warns), then watches it. Ends only when
    /// the chain is replaced, or handed to `scheduleRetry` because it stopped working.
    private func checkLoop(_ c: Chain, _ a: Int, _ g: Int) async {
        var failures = 0
        var dead = 0
        while !Task.isCancelled {
            let s = store.settings()
            let warnOnly = c.warnOnly
            var st = states[c.id] ?? RuleChainStatus(id: c.id, name: c.name)
            do {
                let ip = try await exitIp(c.id)
                if Task.isCancelled || attempt[c.id] != a { return }
                failures = 0; dead = 0
                retryCount[c.id] = nil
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
                } else {
                    st.open = false
                    if report.verdict == .UNKNOWN {
                        st.message = "No reputation source answered — its sites are blocked, retrying"
                        finish(st, a)
                        await pause(60)
                        continue
                    }
                    // No rotation for rule chains: blocked until its IP changes (New IP works on the active chain).
                    st.message = "IP \(ip) is \(report.verdict.word) — its sites are blocked. Make it the active chain to get a new IP."
                    log.info("rules: chain “\(c.name)” exit IP \(ip) is \(report.verdict.word): blocked")
                }
            } catch {
                if Task.isCancelled || attempt[c.id] != a { return }
                failures += 1
                dead = (error as? BridgeError)?.code == "refused" ? dead + 1 : 0
                if !warnOnly {
                    st.open = false
                    st.message = "Couldn't check the IP (\(error.localizedDescription)) — its sites are blocked, retrying"
                    if failures >= 2 { return await rebuild(c, a, g, deadExit: dead >= 2, why: error.localizedDescription) }
                    finish(st, a)
                    await pause(Self.confirmAfter)
                    continue
                }
                st.open = true
                st.message = "Couldn't check the IP (\(error.localizedDescription))"
                _ = try? await Bridge.call("ruleGate", ["chain": c.id, "open": true])
            }
            finish(st, a)
            switch await watch(c, a, checked: st.exitIp) {
            case .failed(let deadExit): return await rebuild(c, a, g, deadExit: deadExit, why: "it stopped answering")
            case .changed:
                guard attempt[c.id] == a else { return }
                log.info("rules: chain “\(c.name)” has another exit IP: checking it")
                if !warnOnly && s.recheckOnConnect {
                    _ = try? await Bridge.call("ruleGate", ["chain": c.id, "open": false])
                    st.open = false
                    st.message = "Checking its new IP…"
                    finish(st, a)
                }
            case .none, .confirm: return // replaced
            }
        }
    }

    /// Looks at the chain's exit IP every 2 minutes until it changed or stopped answering (`.none`: this check is over).
    private func watch(_ c: Chain, _ a: Int, checked: String?) async -> ExitWatch.Action {
        var w = ExitWatch()
        var wait = Self.watchEvery
        while true {
            await pause(wait)
            guard !Task.isCancelled, attempt[c.id] == a else { return .none }
            var act: ExitWatch.Action
            do { act = w.found(try await exitIp(c.id), checked: checked) } catch {
                act = w.failed(deadExit: (error as? BridgeError)?.code == "refused")
            }
            guard !Task.isCancelled, attempt[c.id] == a else { return .none }
            switch act {
            case .none: wait = Self.watchEvery
            case .confirm: wait = Self.confirmAfter
            case .changed, .failed: return act
            }
        }
    }

    /// Sleeps, ended early by `lookSoon` (with a few seconds for the network to settle) or cancellation.
    private func pause(_ seconds: TimeInterval) async {
        let seq = lookSeq
        let end = Date().addingTimeInterval(seconds)
        while !Task.isCancelled, lookSeq == seq, Date() < end {
            try? await Task.sleep(nanoseconds: UInt64(min(5, max(0.1, end.timeIntervalSinceNow)) * 1_000_000_000))
        }
    }

    /// The chain stopped working: its gate closes and it's built again (addresses resolved anew) with the usual backoff.
    /// A dead exit of a sticky session never comes back, so its place gets a new session, unless the IP is kept or the
    /// active chain uses the place (that one switches it, and the rebuild picks it up).
    private func rebuild(_ c: Chain, _ a: Int, _ g: Int, deadExit: Bool, why: String) async {
        guard g == gen, attempt[c.id] == a, !Task.isCancelled else { return }
        log.warning("rules: chain “\(c.name)” doesn't work (\(why)): rebuilding it")
        checks[c.id] = nil; attempt[c.id] = nil
        var st = states[c.id] ?? RuleChainStatus(id: c.id, name: c.name)
        st.open = false
        st.message = "Stopped working — its sites are blocked, reconnecting"
        states[c.id] = st
        if deadExit { renewSession(c) }
        scheduleRetry(c, g)
        publish()
        _ = try? await Bridge.call("ruleGate", ["chain": c.id, "open": false])
    }

    private func renewSession(_ c: Chain) {
        guard let h = c.hop(.PROXY), h.proxyType == .RESIDENTIAL else { return }
        var v = store.settings()
        v.provider = h.provider; v.proxyType = h.proxyType; v.proxyId = h.proxyId; v.location = h.location
        let place = v.sessionKey
        // Another chain of the same place may have renewed it already.
        guard v.connection.sticky, !v.ipLocked, let old = builtSession[c.id], v.sessions[place]?.id == old else { return }
        var renewed = false
        store.updateSettings(notify: false) { renewed = $0.renewPlaceSession(place, lifetime: v.effectiveLifetime) { Presets.newSessionId() } }
        if renewed { log.info("rules: chain “\(c.name)”: its exit is dead, using a new session") }
    }

    private func finish(_ st: RuleChainStatus, _ a: Int) {
        // Only the chain's latest check: one from an earlier build (or before a re-check) must not replace its state.
        guard attempt[st.id] == a, states[st.id] != nil else { return }
        states[st.id] = st
        publish()
    }

    private func exitIp(_ id: String) async throws -> String {
        var last: Error = UserError("no answer")
        var refused = true
        for url in Reputation.ipEcho {
            if Task.isCancelled { throw CancellationError() }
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
                if (error as? BridgeError)?.code != "refused" { refused = false }
            }
        }
        // "refused" only when every try was: the proxy answers, its exit reaches nothing.
        throw BridgeError(message: "Could not determine exit IP: \(last.localizedDescription)", code: refused ? "refused" : "")
    }
}

/// A rule chain that can't be built until the settings change (no account): no retries.
struct RuleConfigError: LocalizedError {
    var message: String
    var errorDescription: String? { message }
}
