package dev.resproxy.data

import kotlinx.serialization.Serializable
import java.security.SecureRandom

// Chains and rules (shared/FORMAT.md → Chains, Rules). A chain is the path apps' internet traffic takes: up to three
// hops (tailnet exit node, VPN, proxy), each kind once, a proxy only last. Kinds and modes are kept as strings so a
// value from a newer version drops that hop instead of failing the whole settings decode.

enum class HopKind { EXIT, VPN, PROXY }

@Serializable
data class Hop(
    val kind: String,
    /** EXIT: the exit node's StableID and its name for display. */
    val exitNode: String = "",
    val exitNodeName: String = "",
    /** VPN: `wg:<profile id>` or `mullvad:<code>`, as [AppSettings.vpnExit]. */
    val vpn: String = "",
    /** PROXY: as the legacy settings fields. */
    val provider: Provider = Provider.IPROYAL,
    val proxyType: ProxyType = ProxyType.RESIDENTIAL,
    val proxyId: String = "",
    val location: Location = Location(),
) {
    val hopKind: HopKind? get() = HopKind.entries.firstOrNull { it.name == kind }

    companion object {
        fun exit(id: String, name: String) = Hop(HopKind.EXIT.name, exitNode = id, exitNodeName = name)
        fun vpn(v: String) = Hop(HopKind.VPN.name, vpn = v)
        fun proxy(p: Provider, t: ProxyType = ProxyType.RESIDENTIAL, proxyId: String = "", location: Location = Location()) =
            Hop(HopKind.PROXY.name, provider = p, proxyType = t, proxyId = proxyId, location = location)
    }
}

@Serializable
data class ChainDns(
    /** `DEFAULT` (the settings' [AppSettings.dns], chains only), `AUTO`, `TAILNET` (the tailnet's DNS settings) or `CUSTOM`. */
    val mode: String = "DEFAULT",
    /** [DnsServer.id]s, or literal addresses (IP, `https://` DoH URL, `tls://` DoT address). */
    val servers: List<String> = emptyList(),
)

/** A saved DNS server: `https://…` (DoH), `tls://host[:port]` (DoT) or an IP / ip:port (DNS over TCP). */
@Serializable
data class DnsServer(
    val id: String = chainId(),
    val name: String = "",
    val address: String = "",
) {
    enum class Kind { DOH, DOT, TCP }

    val kind: Kind? get() = kind(address)

    companion object {
        /** Ready-made servers offered when adding one. */
        val presets = listOf(
            DnsServer("", "Cloudflare (DoH)", "https://cloudflare-dns.com/dns-query"),
            DnsServer("", "Cloudflare (DoT)", "tls://one.one.one.one"),
            DnsServer("", "Quad9 (DoH)", "https://dns.quad9.net/dns-query"),
            DnsServer("", "Quad9 (DoT)", "tls://dns.quad9.net"),
            DnsServer("", "Google (DoH)", "https://dns.google/dns-query"),
            DnsServer("", "Google (DoT)", "tls://dns.google"),
            DnsServer("", "Mullvad (DoH)", "https://dns.mullvad.net/dns-query"),
            DnsServer("", "Mullvad (DoT)", "tls://dns.mullvad.net"),
        )

        /** What an address is, null if none of them (a bare hostname would need DNS itself). */
        fun kind(a: String): Kind? {
            if (a.startsWith("https://") && a.length > 8) return Kind.DOH
            if (a.startsWith("tls://")) {
                val host = a.removePrefix("tls://").split('/').first()
                return if (host.isEmpty() || host.contains(' ')) null else Kind.DOT
            }
            return if (isIpServer(a)) Kind.TCP else null
        }

        fun isIpServer(s: String): Boolean {
            var host = s
            if (s.startsWith("[") && s.contains(']')) host = s.substring(1, s.indexOf(']'))
            else if (s.count { it == ':' } == 1) host = s.substringBefore(':')
            val v4 = host.split('.')
            if (v4.size == 4 && v4.all { it.toIntOrNull()?.let { n -> n in 0..255 && it.isNotEmpty() && it.all(Char::isDigit) } == true }) return true
            return host.contains(':') && host.all { it.isDigit() || it.lowercaseChar() in 'a'..'f' || it == ':' || it == '.' }
        }
    }
}

@Serializable
data class Chain(
    val id: String = chainId(),
    val name: String = "",
    val hops: List<Hop> = emptyList(),
    val dns: ChainDns = ChainDns(),
    /** `BLOCK` or `WARN` for a proxy exit's bad IP; "" only before [normalizeChains] fills in [AppSettings.badIpAction]. */
    val badIpAction: String = "",
    /** The tailnet runs while this chain is active (always with an exit node hop); null only before [normalizeChains]
     *  fills in the settings-wide `tailnet.enabled` (chains saved before the field existed). */
    val tailnet: Boolean? = null,
) {
    fun hop(k: HopKind): Hop? = hops.firstOrNull { it.hopKind == k }

    /** The tailnet is on in this chain: switched on, or needed by its exit node hop. */
    val usesTailnet: Boolean get() = tailnet == true || hop(HopKind.EXIT) != null

    /** Traffic goes through a bad IP with a warning; exits without a proxy always only warn. */
    val warnOnly: Boolean get() = badIpAction == "WARN" || hops.lastOrNull()?.hopKind != HopKind.PROXY

    /** Kinds that can be inserted at [index] (0 = right after the device). */
    fun insertable(index: Int): List<HopKind> = HopKind.entries.filter { k ->
        hop(k) == null && (index == 0 || hops[index - 1].hopKind != HopKind.PROXY) && (k != HopKind.PROXY || index == hops.size)
    }

    companion object {
        /** Known kinds, each once, nothing after a proxy. */
        fun valid(hops: List<Hop>): List<Hop> {
            val out = mutableListOf<Hop>()
            val seen = mutableSetOf<HopKind>()
            for (h in hops) {
                val k = h.hopKind ?: continue
                if (!seen.add(k)) continue
                out += h
                if (k == HopKind.PROXY) break
            }
            return out
        }
    }
}

@Serializable
data class Rule(
    val id: String = chainId(),
    val name: String = "",
    val enabled: Boolean = true,
    /** Domains (subdomains included), IPs or CIDRs. */
    val match: List<String> = emptyList(),
    /** A [Chain.id], [DIRECT] or [BLOCK]. */
    val target: String = DIRECT,
) {
    companion object {
        const val DIRECT = "DIRECT"
        const val BLOCK = "BLOCK"
    }
}

private val rng = SecureRandom()
fun chainId(): String = (1..8).map { "abcdefghijklmnopqrstuvwxyz0123456789"[rng.nextInt(36)] }.joinToString("")

/** The chain in use ([AppSettings.activeChain], else the first). */
val AppSettings.chain: Chain get() = chains.firstOrNull { it.id == activeChain } ?: chains.firstOrNull() ?: legacyChain()

/** The DNS addresses the engine gets for [c] (empty = automatic: the last hop resolves). */
fun AppSettings.dnsAddresses(c: Chain): List<String> {
    val d = if (c.dns.mode == "DEFAULT") dns else c.dns
    if (d.mode == "TAILNET") return listOf(DNS_TAILNET)
    if (d.mode != "CUSTOM") return emptyList()
    return d.servers.mapNotNull { e ->
        val saved = dnsServers.firstOrNull { it.id == e }
        if (saved != null) saved.address.takeIf { saved.kind != null } else e.takeIf { DnsServer.kind(it) != null }
    }
}

/**
 * The active chain runs as the light tunnel (shared/FORMAT.md → Chains, Direct): no hops, automatic or tailnet DNS (the
 * VPN's DNS server then asks the tailnet's nameservers directly) and no site rule. Only the tailnet (and accepted subnet
 * routes), when on, goes into the VPN, everything else goes
 * direct with the phone's own IP, which is still checked (warn only). The service also needs "Block connections
 * without VPN" off (with it, nothing outside the VPN would have internet).
 */
val AppSettings.directLight: Boolean
    get() = chain.hops.isEmpty() && dnsAddresses(chain).let { it.isEmpty() || it == listOf(DNS_TAILNET) } &&
        rules.none { it.enabled && it.match.isNotEmpty() }

/** The engine's DNS entry for the tailnet's own DNS settings (its nameservers and split DNS). */
const val DNS_TAILNET = "tailnet"

/** This phone left the tailnet: off in every chain (chains with an exit node keep it, they can't run without). */
fun AppSettings.tailnetOffEverywhere(): AppSettings =
    copy(chains = chains.map { it.copy(tailnet = false) }, tailnet = tailnet.copy(enabled = false))

/** The tailnet node runs (while ResProxy is on): the active chain has it on, or a site rule sends traffic to a chain
 *  that does. `tailnet.enabled` mirrors this. */
val AppSettings.tailnetNeeded: Boolean
    get() = chain.usesTailnet || rules.any { r -> r.enabled && r.match.isNotEmpty() && chains.any { it.id == r.target && it.usesTailnet } }

/** Chains (by name) that pick saved server [id], and whether the default DNS does. */
fun AppSettings.usersOfDnsServer(id: String): Pair<List<String>, Boolean> =
    chains.filter { it.dns.mode == "CUSTOM" && id in it.dns.servers }.map { it.name.ifEmpty { "Unnamed" } } to (id in dns.servers)

/** Removes a saved server and every pick of it; a custom list left empty becomes automatic. */
fun AppSettings.removeDnsServer(id: String): AppSettings {
    fun strip(d: ChainDns): ChainDns {
        val l = d.servers - id
        return if (d.mode == "CUSTOM" && l.isEmpty()) ChainDns("AUTO") else d.copy(servers = l)
    }
    return copy(dnsServers = dnsServers.filter { it.id != id }, dns = strip(dns), chains = chains.map { it.copy(dns = strip(it.dns)) })
}

/** How [d] reads in the UI (servers by name). */
fun AppSettings.dnsLabel(d: ChainDns): String = when (d.mode) {
    "DEFAULT" -> "Default (" + dnsLabel(dns) + ")"
    "TAILNET" -> "Tailnet DNS"
    "CUSTOM" -> d.servers.joinToString(", ") { e -> dnsServers.firstOrNull { it.id == e }?.name?.ifEmpty { null } ?: e }.ifEmpty { "Automatic" }
    else -> "Automatic"
}

/** The chain the legacy fields describe: VPN (when chained) then the proxy. */
fun AppSettings.legacyChain(): Chain {
    val hops = mutableListOf<Hop>()
    if (chainEnabled && vpnExit.isNotEmpty()) hops += Hop.vpn(vpnExit)
    hops += Hop.proxy(provider, proxyType, proxyId, location)
    return Chain("main", "My chain", hops)
}

/** After decoding: never without a chain, valid hops and rules, a valid active chain, legacy fields mirroring it. */
fun AppSettings.normalizeChains(): AppSettings {
    val seen = mutableSetOf<String>()
    val action = if (badIpAction == "WARN") "WARN" else "BLOCK"
    var list = chains.filter { seen.add(it.id) }.map {
        it.copy(hops = Chain.valid(it.hops), dns = it.dns.copy(mode = if (it.dns.mode in listOf("AUTO", "CUSTOM", "TAILNET")) it.dns.mode else "DEFAULT", servers = it.dns.servers.distinct()),
            badIpAction = if (it.badIpAction == "WARN" || it.badIpAction == "BLOCK") it.badIpAction else action).let { c ->
            c.copy(tailnet = c.hop(HopKind.EXIT) != null || (c.tailnet ?: tailnet.enabled))
        }
    }
    if (list.isEmpty()) list = listOf(legacyChain().copy(badIpAction = action, tailnet = tailnet.enabled))
    val active = activeChain.takeIf { a -> list.any { it.id == a } } ?: list[0].id
    val cleanRules = rules.map { r -> r.copy(match = r.match.map { it.trim().lowercase() }.filter { it.isNotEmpty() }.distinct()) }
    val globalDns = dns.copy(mode = if (dns.mode == "CUSTOM" || dns.mode == "TAILNET") dns.mode else "AUTO", servers = dns.servers.distinct())
    return copy(chains = list, activeChain = active, rules = cleanRules, badIpAction = action, dns = globalDns).mirrorLegacy()
}

/** Active chain → legacy fields (Chrome and older builds read those). */
fun AppSettings.mirrorLegacy(): AppSettings {
    val c = chain
    var s = this
    c.hop(HopKind.PROXY)?.let { p -> s = s.copy(provider = p.provider, proxyType = p.proxyType, proxyId = p.proxyId, location = p.location) }
    val v = c.hop(HopKind.VPN)
    s = s.copy(chainEnabled = v != null, vpnExit = v?.vpn ?: s.vpnExit)
    return s.copy(tailnet = s.tailnet.copy(enabled = s.tailnetNeeded))
}

/**
 * A save: legacy edits (code that still sets provider, location, VPN) go into the active chain unless the chains
 * themselves changed; then the legacy fields mirror the active chain.
 */
fun AppSettings.reconcile(before: AppSettings): AppSettings = reconcileChains(before).let { s ->
    // Another place (a chain switch, a pushed or edited chain, the pickers) or back to residential: that place's
    // remembered session, or none (the service makes one). The previous place's session must never follow along: it
    // would be saved under the new place and the place's own IP lost. The same place keeps its session (New IP).
    if (s.proxyType == ProxyType.RESIDENTIAL && (s.sessionKey != before.sessionKey || before.proxyType != ProxyType.RESIDENTIAL)) s.restoreSession() else s
}

private fun AppSettings.reconcileChains(before: AppSettings): AppSettings {
    if (chains != before.chains || activeChain != before.activeChain) return normalizeChains()
    val i = chains.indexOfFirst { it.id == activeChain }
    if (i < 0) return normalizeChains()
    var hops = chains[i].hops
    val pi = hops.indexOfFirst { it.hopKind == HopKind.PROXY }
    if (pi >= 0 && (provider != before.provider || proxyType != before.proxyType || proxyId != before.proxyId || location != before.location)) {
        hops = hops.toMutableList().also { it[pi] = Hop.proxy(provider, proxyType, proxyId, location) }
    }
    if (chainEnabled != before.chainEnabled || vpnExit != before.vpnExit) {
        val l = hops.filter { it.hopKind != HopKind.VPN }.toMutableList()
        if (chainEnabled && vpnExit.isNotEmpty()) {
            val at = l.indexOfFirst { it.hopKind == HopKind.PROXY }
            l.add(if (at < 0) l.size else at, Hop.vpn(vpnExit))
        }
        hops = l
    }
    // The tailnet switch (Home card, Tailnet page) turns it on or off in the active chain.
    val tn = if (tailnet.enabled != before.tailnet.enabled) tailnet.enabled else chains[i].tailnet
    return copy(chains = chains.toMutableList().also { it[i] = it[i].copy(hops = Chain.valid(hops), tailnet = tn) }).normalizeChains()
}
