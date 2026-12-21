package dev.resproxy.vpn

// Site rules in the service (shared/FORMAT.md → Rules), as iOS's Tunnel/RuleRunner.swift. The relays ask [route] which
// rule a target matches; each other chain a rule names is built in the engine next to the active one (ChainEngine
// .ruleChain) with its own gate here, closed until its exit IP was checked: open when it passes (or the chain only
// warns). Rule chains don't rotate; their traffic never goes through the active chain instead.

import dev.resproxy.AppContainer
import dev.resproxy.data.AppSettings
import dev.resproxy.data.Chain
import dev.resproxy.data.DiagLog
import dev.resproxy.data.Hop
import dev.resproxy.data.HopKind
import dev.resproxy.data.Profile
import dev.resproxy.data.ProxyType
import dev.resproxy.data.RuleMatcher
import dev.resproxy.data.RulePlan
import dev.resproxy.data.Verdict
import dev.resproxy.data.dnsAddresses
import dev.resproxy.data.chain
import dev.resproxy.data.rulePlan
import dev.resproxy.net.ChainEngine
import dev.resproxy.net.LocalHttpProxy
import dev.resproxy.net.Resolver
import dev.resproxy.net.RuleRoute
import dev.resproxy.net.SocksRefusedException
import dev.resproxy.net.TrafficGate
import dev.resproxy.net.Upstream
import dev.resproxy.provider.Presets
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.Serializable
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong

/** A rule chain's state for the UI. */
@Serializable
data class RuleChainStatus(
    val id: String,
    val name: String,
    val exitIp: String? = null,
    val verdict: Verdict? = null,
    val open: Boolean = false,
    val message: String? = null,
)

class RuleRunner(private val container: AppContainer, private val scope: CoroutineScope) : RuleRoute {
    private val lock = Mutex()
    @Volatile private var matcher: RuleMatcher? = null
    private val gates = ConcurrentHashMap<String, TrafficGate>()
    private val checks = ConcurrentHashMap<String, Job>()
    private val proxies = ConcurrentHashMap<String, LocalHttpProxy>()
    /** Read and replaced under [stateLock] (the checks run on their own jobs). */
    private var states = mapOf<String, RuleChainStatus>()
    private val stateLock = Any()
    /** Which check of a chain may write its state and open its gate: the latest one started for it. */
    private val attempt = ConcurrentHashMap<String, Int>()
    private val attemptSeq = java.util.concurrent.atomic.AtomicInteger()
    private var builtKey: String? = null
    /**
     * What decides a rule chain's verdict (threshold, checks on / off, each chain's Block / Warn only) when its IP was
     * last checked: a change checks again, without rebuilding the chains.
     */
    private var builtDecision = ""
    private var plan = RulePlan()
    /** Bumped by [stopNow]. */
    @Volatile private var gen = 0

    override val up = AtomicLong()
    override val down = AtomicLong()

    /** For the relays: null while no rule applies. */
    fun route(): RuleRoute? = if (matcher?.isEmpty == false) this else null

    /** The exit node the rule chains need while the active chain has none. */
    val exitNode: String? get() = plan.exitNode

    override fun target(host: String): String? = matcher?.match(host)?.takeIf { it != RulePlan.DEFAULT }

    override fun openChain(id: String, host: String, port: Int): Socket {
        val g = gates[id] ?: throw SocksRefusedException("$host: its chain isn't running", 2)
        if (!g.await(GATE_WAIT_MS)) throw SocksRefusedException("$host: its chain's IP didn't pass", 2)
        return Upstream(ChainEngine.ruleEndpoint(id)).open(host, port)
    }

    /**
     * Puts the rules' matcher in force right away, before the relays accept anything after a connect (D3): BLOCK and
     * DIRECT apply at once, a rule chain's sites are refused until [apply] has built it and its IP passed. Without
     * this, sites of a Blocked / other-chain rule went through the active chain until the first [apply] finished.
     */
    fun prime(s: AppSettings) {
        val r = s.rulePlan().rules
        matcher = if (r.isEmpty()) null else RuleMatcher(r)
    }

    /**
     * Applies the rules after a settings change or a rebuild of the active chain ([activeRebuilt]: chains sharing its
     * VPN tunnel must be rebuilt, the old tunnel is gone).
     */
    suspend fun apply(activeRebuilt: Boolean = false) = lock.withLock {
        // A teardown ([stopNow]) while this runs wins: nothing built here may outlive it.
        val g = gen
        val s = container.settings.current()
        val next = s.rulePlan()
        // The key is made of what the user set, not of resolved addresses (round-robin DNS would rebuild every time).
        val keySpecs = mutableMapOf<String, Any>()
        val errors = next.refused.toMutableMap()
        // One sticky session per place, decided once: the same ids go into the key and into the chains.
        val sessions = placeSessions(next.chains, s)
        if (g != gen) return@withLock
        for (c in next.chains) {
            try {
                keySpecs[c.id] = hops(c, s, c.id in next.sharesVpn, resolveNames = false, sessions) to s.dnsAddresses(c)
            } catch (e: Exception) {
                errors[c.id] = e.message ?: e.javaClass.simpleName
            }
        }
        val key = listOf(next.rules, keySpecs, errors, next.sharesVpn).toString()
        val decision = listOf(s.rotateThreshold, s.recheckOnConnect, next.chains.map { it.id to it.warnOnly }).toString()
        val force = activeRebuilt && next.sharesVpn.isNotEmpty()
        if (g != gen) return@withLock
        if (!force && key == builtKey) {
            if (decision != builtDecision) {
                builtDecision = decision
                plan = next
                recheck(next.chains)
            }
            return@withLock
        }
        builtDecision = decision
        // The rule chains' exit node, while the active chain has none (one exit-node setting per tailnet node);
        // none when no rule needs one.
        if (s.chain.hop(HopKind.EXIT) == null) container.tailnet.useExit(next.exitNode.orEmpty())
        val first = builtKey == null
        if (next.rules.isEmpty()) {
            stopLocked()
            builtKey = key
            plan = next
            return@withLock
        }
        builtKey = key
        plan = next
        DiagLog.log("rules: ${next.rules.size} rule(s), ${next.chains.size} other chain(s)" + if (first) "" else " (changed)")
        matcher = RuleMatcher(next.rules)
        val names = s.chains.associate { it.id to it.name }
        // Everything is rebuilt (cheap; the IPs are checked again).
        for (id in synchronized(stateLock) { states.keys } + gates.keys) stopChain(id)
        // Every state is published before its check starts: a check that finished while the next chain was still
        // starting found no entry (or one that was replaced afterwards) and its chain stayed on "Checking its IP…".
        synchronized(stateLock) { states = emptyMap() }
        for (c in next.chains) {
            if (c.id in errors) continue
            var st = RuleChainStatus(c.id, c.name)
            try {
                val hops = hops(c, s, c.id in next.sharesVpn, resolveNames = true, sessions)
                if (g != gen) return@withLock
                ChainEngine.ruleChain(c.id, hops, s.dnsAddresses(c), c.id in next.sharesVpn)
                if (g != gen) { runCatching { ChainEngine.ruleStop(c.id) }; return@withLock }
                gates[c.id] = TrafficGate()
                proxies[c.id] = LocalHttpProxy(Upstream(ChainEngine.ruleEndpoint(c.id)), token = dev.resproxy.net.LocalLogin.randomToken(16)).also { it.start() }
                st = st.copy(message = "Checking its IP…")
                put(st)
                startCheck(c)
                if (g != gen) { stopChain(c.id); return@withLock }
            } catch (e: Exception) {
                st = st.copy(message = "Couldn't start: ${e.message} — its sites are blocked")
                DiagLog.log("rules: chain “${c.name}”: ${e.message}")
                put(st)
            }
        }
        for ((id, why) in errors) {
            val st = RuleChainStatus(id, names[id] ?: id, message = "$why — its sites are blocked")
            put(st)
            DiagLog.log("rules: chain “${st.name}”: $why")
        }
        publish()
    }

    private fun put(st: RuleChainStatus) = synchronized(stateLock) { states = states + (st.id to st) }

    private fun startCheck(c: Chain) {
        checks.remove(c.id)?.cancel()
        val a = attemptSeq.incrementAndGet()
        attempt[c.id] = a
        checks[c.id] = scope.launch { checkLoop(c, a) }
    }

    /**
     * The threshold, checks on / off or a chain's Block / Warn only changed: the running rule chains' IPs are judged
     * again (their gates closed meanwhile; reports are cached, so it is quick). Chains and sessions stay as they are.
     */
    private fun recheck(chains: List<Chain>) {
        DiagLog.log("rules: IP check settings changed, re-checking")
        for (c in chains) {
            val gate = gates[c.id] ?: continue
            checks.remove(c.id)?.cancel()
            attempt.remove(c.id)
            gate.close()
            val st = synchronized(stateLock) { states[c.id] } ?: RuleChainStatus(c.id, c.name)
            put(st.copy(open = false, message = "Checking its IP…"))
            startCheck(c)
        }
        publish()
    }

    /** Everything off (teardown; no suspending). An [apply] still running stops at its next step. */
    fun stopNow() {
        gen++
        matcher = null
        (gates.keys + checks.keys + proxies.keys).toSet().forEach { stopChain(it) }
        runCatching { ChainEngine.ruleStop("") }
        synchronized(stateLock) { states = emptyMap() }
        builtKey = null
        builtDecision = ""
        plan = RulePlan()
        TunnelState.update { it.copy(ruleChains = null) }
    }

    private fun stopLocked() {
        matcher = null
        (gates.keys + checks.keys + proxies.keys).toSet().forEach { stopChain(it) }
        runCatching { ChainEngine.ruleStop("") }
        synchronized(stateLock) { states = emptyMap() }
        TunnelState.update { it.copy(ruleChains = null) }
    }

    private fun stopChain(id: String) {
        checks.remove(id)?.cancel()
        attempt.remove(id)
        gates.remove(id)?.close()
        proxies.remove(id)?.stop()
        runCatching { ChainEngine.ruleStop(id) }
    }

    private fun publish() {
        val list = synchronized(stateLock) { states.values.sortedBy { it.name } }
        TunnelState.update { it.copy(ruleChains = list.ifEmpty { null }) }
    }

    /**
     * A check's result, only from the chain's latest check [a]: one from an earlier build (or before a re-check) must
     * neither replace the state nor open the gate of the chain that replaced it. [open] opens the gate with it.
     */
    private fun finish(st: RuleChainStatus, a: Int, open: Boolean = false): Boolean {
        synchronized(stateLock) {
            if (attempt[st.id] != a || st.id !in states) return false
            if (open) gates[st.id]?.open()
            states = states + (st.id to st)
        }
        publish()
        return true
    }

    private fun place(s: AppSettings, h: Hop) = s.copy(provider = h.provider, proxyType = h.proxyType, proxyId = h.proxyId, location = h.location)
    private fun sticky(v: AppSettings) = v.proxyType == ProxyType.RESIDENTIAL && v.connection.sticky

    /**
     * The sticky session of every place the rule chains use (session key → id), remembered like the active chain's
     * so each place keeps its IP. Decided against the settings as they are now, in one save, and only saved when a
     * place had none: writing each place from one old copy dropped the others' sessions, and every apply then made
     * new ones (new IPs, a rebuild each time).
     */
    private suspend fun placeSessions(chains: List<Chain>, s: AppSettings): Map<String, String> {
        val places = chains.flatMap { it.hops }.filter { it.hopKind == HopKind.PROXY }.map { place(s, it) }.filter { sticky(it) }
            .associate { it.sessionKey to it.effectiveLifetime }
        if (places.isEmpty()) return emptyMap()
        val cur = container.settings.current()
        val (next, ids) = cur.withPlaceSessions(places) { Presets.newSessionId() }
        if (next === cur) return ids // every place has its session: nothing to save
        var out = ids
        container.settings.update { cur -> cur.withPlaceSessions(places) { Presets.newSessionId() }.also { out = it.second }.first }
        return out
    }

    /** The engine hops for [c]; with [resolveNames] the first hop's hostname is resolved (on this side, DoH fallback). */
    private suspend fun hops(c: Chain, s: AppSettings, sharesVpn: Boolean, resolveNames: Boolean, sessions: Map<String, String>): List<ChainEngine.Hop> {
        val out = mutableListOf<ChainEngine.Hop>()
        val first = c.hops.firstOrNull()?.hopKind
        val resolve = { h: String -> if (resolveNames) Resolver.resolve(h).hostAddress ?: h else h }
        for (h in c.hops) when (h.hopKind) {
            HopKind.EXIT -> out += ChainEngine.Hop.Exit(h.exitNode)
            HopKind.VPN -> out += if (sharesVpn) ChainEngine.Hop.SharedVpn else {
                val (_, cfg) = container.resolveVpn(s.copy(chainEnabled = true, vpnExit = h.vpn)) ?: error("No VPN")
                ChainEngine.Hop.Vpn(cfg.toWgQuick(if (first == HopKind.VPN) resolve else { x -> x }))
            }
            HopKind.PROXY -> {
                val v = place(s, h).let { it.copy(sessionId = if (sticky(it)) sessions[it.sessionKey].orEmpty() else it.sessionId) }
                val acc = container.accounts.get(h.provider)?.takeIf { it.ready(h.proxyType) }
                    ?: error("No ${h.provider.label} ${h.proxyType.label} account or proxy")
                val ep = Presets.build(Profile.from(acc, v, v.sessionId))
                out += ChainEngine.Hop.Proxy(if (first == HopKind.PROXY) ep.copy(host = resolve(ep.host)) else ep)
            }
            null -> Unit
        }
        return out
    }

    /** Checks the chain's exit IP until it has a verdict; the gate opens if it passes or the chain only warns. */
    private suspend fun checkLoop(c: Chain, a: Int) {
        while (scope.isActive) {
            val s = container.settings.current()
            var st = synchronized(stateLock) { states[c.id] } ?: RuleChainStatus(c.id, c.name)
            val port = proxies[c.id]?.port ?: return
            try {
                val ip = container.reputation.exitIp(port).ip
                st = st.copy(exitIp = ip)
                val report = container.reputation.check(ip, false, fallbackProxyPort = port)
                st = st.copy(verdict = report.verdict)
                val passed = report.verdict != Verdict.UNKNOWN && report.verdict.severity < s.rotateThreshold.severity
                if (passed || c.warnOnly || !s.recheckOnConnect) {
                    val w = if (report.verdict == Verdict.UNKNOWN) "No reputation source answered" else "IP is ${report.verdict.name.lowercase()}"
                    if (finish(st.copy(open = true, message = if (passed || !s.recheckOnConnect) null else "$w (warn only)"), a, open = true))
                        DiagLog.log("rules: chain “${c.name}” exit IP $ip ${report.verdict}: traffic allowed")
                    return
                }
                if (report.verdict != Verdict.UNKNOWN) {
                    // No rotation for rule chains: blocked until the user changes the chain.
                    finish(st.copy(open = false, message = "IP $ip is ${report.verdict.name.lowercase()} — its sites are blocked. Make it the active chain to get a new IP."), a)
                    DiagLog.log("rules: chain “${c.name}” exit IP $ip is ${report.verdict}: blocked")
                    return
                }
                finish(st.copy(open = false, message = "No reputation source answered — its sites are blocked, retrying"), a)
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: Exception) {
                if (c.warnOnly) {
                    finish(st.copy(open = true, message = "Couldn't check the IP (${e.message})"), a, open = true)
                    return
                }
                finish(st.copy(open = false, message = "Couldn't check the IP (${e.message}) — its sites are blocked, retrying"), a)
            }
            delay(60_000)
        }
    }

    companion object {
        private const val GATE_WAIT_MS = 8_000L
    }
}
