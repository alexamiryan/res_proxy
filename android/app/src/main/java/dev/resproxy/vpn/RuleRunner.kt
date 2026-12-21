package dev.resproxy.vpn

// Site rules in the service (shared/FORMAT.md → Rules), as iOS's Tunnel/RuleRunner.swift. The relays ask [route] which
// rule a target matches; each other chain a rule names is built in the engine next to the active one (ChainEngine
// .ruleChain) with its own gate here, closed until its exit IP was checked: open when it passes (or the chain only
// warns). Rule chains don't rotate; their traffic never goes through the active chain instead.

import dev.resproxy.AppContainer
import dev.resproxy.data.AppSettings
import dev.resproxy.data.Chain
import dev.resproxy.data.DiagLog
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
    private var states = mapOf<String, RuleChainStatus>()
    private var builtKey: String? = null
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
        for (c in next.chains) {
            try {
                keySpecs[c.id] = hops(c, s, c.id in next.sharesVpn, resolveNames = false) to s.dnsAddresses(c)
            } catch (e: Exception) {
                errors[c.id] = e.message ?: e.javaClass.simpleName
            }
        }
        val key = listOf(next.rules, keySpecs, errors, next.sharesVpn, next.chains.map { it.warnOnly }).toString()
        val force = activeRebuilt && next.sharesVpn.isNotEmpty()
        if (!force && key == builtKey) return@withLock
        if (g != gen) return@withLock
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
        for (id in states.keys + gates.keys) stopChain(id)
        val out = mutableMapOf<String, RuleChainStatus>()
        for (c in next.chains) {
            if (c.id in errors) continue
            var st = RuleChainStatus(c.id, c.name)
            try {
                val hops = hops(c, s, c.id in next.sharesVpn, resolveNames = true)
                if (g != gen) return@withLock
                ChainEngine.ruleChain(c.id, hops, s.dnsAddresses(c), c.id in next.sharesVpn)
                if (g != gen) { runCatching { ChainEngine.ruleStop(c.id) }; return@withLock }
                gates[c.id] = TrafficGate()
                proxies[c.id] = LocalHttpProxy(Upstream(ChainEngine.ruleEndpoint(c.id)), token = dev.resproxy.net.LocalLogin.randomToken(16)).also { it.start() }
                st = st.copy(message = "Checking its IP…")
                checks[c.id] = scope.launch { checkLoop(c) }
                if (g != gen) { stopChain(c.id); return@withLock }
            } catch (e: Exception) {
                st = st.copy(message = "Couldn't start: ${e.message} — its sites are blocked")
                DiagLog.log("rules: chain “${c.name}”: ${e.message}")
            }
            out[c.id] = st
        }
        for ((id, why) in errors) {
            val st = RuleChainStatus(id, names[id] ?: id, message = "$why — its sites are blocked")
            out[id] = st
            DiagLog.log("rules: chain “${st.name}”: $why")
        }
        states = out
        publish()
    }

    /** Everything off (teardown; no suspending). An [apply] still running stops at its next step. */
    fun stopNow() {
        gen++
        matcher = null
        (gates.keys + checks.keys + proxies.keys).toSet().forEach { stopChain(it) }
        runCatching { ChainEngine.ruleStop("") }
        states = emptyMap()
        builtKey = null
        plan = RulePlan()
        TunnelState.update { it.copy(ruleChains = null) }
    }

    private fun stopLocked() {
        matcher = null
        (gates.keys + checks.keys + proxies.keys).toSet().forEach { stopChain(it) }
        runCatching { ChainEngine.ruleStop("") }
        states = emptyMap()
        TunnelState.update { it.copy(ruleChains = null) }
    }

    private fun stopChain(id: String) {
        checks.remove(id)?.cancel()
        gates.remove(id)?.close()
        proxies.remove(id)?.stop()
        runCatching { ChainEngine.ruleStop(id) }
    }

    private fun publish() {
        val list = states.values.sortedBy { it.name }
        TunnelState.update { it.copy(ruleChains = list.ifEmpty { null }) }
    }

    private fun finish(st: RuleChainStatus) {
        if (st.id !in states) return
        states = states + (st.id to st)
        publish()
    }

    /** The engine hops for [c]; with [resolveNames] the first hop's hostname is resolved (on this side, DoH fallback). */
    private suspend fun hops(c: Chain, s: AppSettings, sharesVpn: Boolean, resolveNames: Boolean): List<ChainEngine.Hop> {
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
                var v = s.copy(provider = h.provider, proxyType = h.proxyType, proxyId = h.proxyId, location = h.location)
                val acc = container.accounts.get(h.provider)?.takeIf { it.ready(h.proxyType) }
                    ?: error("No ${h.provider.label} ${h.proxyType.label} account or proxy")
                if (h.proxyType == ProxyType.RESIDENTIAL && v.connection.sticky) {
                    v = v.restoreSession()
                    if (v.sessionId.isEmpty()) {
                        // A new session for this place, remembered like the active chain's (so its IP stays).
                        v = v.withSession(Presets.newSessionId())
                        val sessions = v.sessions
                        container.settings.update { it.copy(sessions = sessions) }
                    }
                }
                val ep = Presets.build(Profile.from(acc, v, v.sessionId))
                out += ChainEngine.Hop.Proxy(if (first == HopKind.PROXY) ep.copy(host = resolve(ep.host)) else ep)
            }
            null -> Unit
        }
        return out
    }

    /** Checks the chain's exit IP until it has a verdict; the gate opens if it passes or the chain only warns. */
    private suspend fun checkLoop(c: Chain) {
        while (scope.isActive) {
            val s = container.settings.current()
            var st = states[c.id] ?: RuleChainStatus(c.id, c.name)
            val port = proxies[c.id]?.port ?: return
            try {
                val ip = container.reputation.exitIp(port).ip
                st = st.copy(exitIp = ip)
                val report = container.reputation.check(ip, false, fallbackProxyPort = port)
                st = st.copy(verdict = report.verdict)
                val passed = report.verdict != Verdict.UNKNOWN && report.verdict.severity < s.rotateThreshold.severity
                if (passed || c.warnOnly || !s.recheckOnConnect) {
                    gates[c.id]?.open()
                    val w = if (report.verdict == Verdict.UNKNOWN) "No reputation source answered" else "IP is ${report.verdict.name.lowercase()}"
                    finish(st.copy(open = true, message = if (passed || !s.recheckOnConnect) null else "$w (warn only)"))
                    DiagLog.log("rules: chain “${c.name}” exit IP $ip ${report.verdict}: traffic allowed")
                    return
                }
                if (report.verdict != Verdict.UNKNOWN) {
                    // No rotation for rule chains: blocked until the user changes the chain.
                    finish(st.copy(open = false, message = "IP $ip is ${report.verdict.name.lowercase()} — its sites are blocked. Make it the active chain to get a new IP."))
                    DiagLog.log("rules: chain “${c.name}” exit IP $ip is ${report.verdict}: blocked")
                    return
                }
                finish(st.copy(open = false, message = "No reputation source answered — its sites are blocked, retrying"))
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: Exception) {
                if (c.warnOnly) {
                    gates[c.id]?.open()
                    finish(st.copy(open = true, message = "Couldn't check the IP (${e.message})"))
                    return
                }
                finish(st.copy(open = false, message = "Couldn't check the IP (${e.message}) — its sites are blocked, retrying"))
            }
            delay(60_000)
        }
    }

    companion object {
        private const val GATE_WAIT_MS = 8_000L
    }
}
