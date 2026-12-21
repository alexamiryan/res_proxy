package dev.resproxy.data

import dev.resproxy.net.IpLiteral

// Site rules (shared/FORMAT.md → Rules): which chains run next to the active one, and the matcher the relays ask.
// Ported from iOS (ResProxyCore Chains.swift `rulePlan`, the Go relay's `compileRules` / `matchRule`); the shared
// vector shared/test-vectors/rules.json checks both plans.

data class RulePlan(
    /** Enabled rules with sites, in order; target `DIRECT`, `BLOCK`, `DEFAULT` (the active chain) or a chain id. */
    val rules: List<Entry> = emptyList(),
    /** Chains to build besides the active one, in first-use order. */
    val chains: List<Chain> = emptyList(),
    /** Chains a rule names that can't run next to the active chain (their sites are refused): id → why. */
    val refused: Map<String, String> = emptyMap(),
    /** Chains whose VPN hop is the active chain's: they use its tunnel. */
    val sharesVpn: Set<String> = emptySet(),
    /** The exit node the rule chains need while the active chain has none. */
    val exitNode: String? = null,
) {
    data class Entry(val match: List<String>, val target: String)

    companion object {
        const val DEFAULT = "DEFAULT"
    }
}

/**
 * One WireGuard tunnel and one exit node at a time (memory, and one exit-node setting per tailnet node): a rule chain
 * may share the active chain's VPN or exit node, or bring its own when the active chain has none.
 */
fun AppSettings.rulePlan(): RulePlan {
    val active = chain
    var vpnInUse = active.hop(HopKind.VPN)?.vpn
    var exitInUse = active.hop(HopKind.EXIT)?.exitNode
    val rules = mutableListOf<RulePlan.Entry>()
    val chainsOut = mutableListOf<Chain>()
    val refused = linkedMapOf<String, String>()
    val shares = linkedSetOf<String>()
    var exitNode: String? = null
    for (r in this.rules) {
        if (!r.enabled || r.match.isEmpty()) continue
        var target = r.target
        if (target != Rule.DIRECT && target != Rule.BLOCK) {
            if (target == active.id) {
                target = RulePlan.DEFAULT
            } else {
                val c = chains.firstOrNull { it.id == target } ?: continue // the chain was deleted: the rule is skipped
                if (chainsOut.none { it.id == c.id } && c.id !in refused) {
                    val name = if (c.name.isEmpty()) "This chain" else "“${c.name}”"
                    val v = c.hop(HopKind.VPN)?.vpn
                    val e = c.hop(HopKind.EXIT)?.exitNode
                    when {
                        v != null && e != null -> refused[c.id] = "$name has a VPN after an exit node, which isn't supported yet"
                        v != null && v != active.hop(HopKind.VPN)?.vpn && vpnInUse != null ->
                            refused[c.id] = "$name needs a second VPN tunnel; only one VPN runs at a time (use the same VPN as the active chain)"
                        e != null && exitInUse != null && e != exitInUse ->
                            refused[c.id] = "$name uses another exit node; only one exit node works at a time"
                        else -> {
                            if (v != null) {
                                if (v == active.hop(HopKind.VPN)?.vpn) shares += c.id else vpnInUse = v
                            }
                            if (e != null && exitInUse == null) {
                                exitInUse = e
                                exitNode = e
                            }
                            chainsOut += c
                        }
                    }
                }
            }
        }
        val match = r.match.mapNotNull(::normalizeMatch).distinct()
        if (match.isEmpty()) continue
        rules += RulePlan.Entry(match, target)
    }
    return RulePlan(rules, chainsOut, refused, shares, exitNode)
}

/**
 * The relays' matcher: the first rule whose sites match. Domains match the name apps asked for (subdomains included);
 * IPs / CIDRs only targets given as IP addresses.
 */
class RuleMatcher(entries: List<RulePlan.Entry>) {
    private class Compiled(val domains: List<String>, val nets: List<Cidr>, val target: String)

    private val rules: List<Compiled> = entries.map { e ->
        val domains = mutableListOf<String>()
        val nets = mutableListOf<Cidr>()
        for (raw in e.match) {
            val m = raw.trim().lowercase().removeSuffix(".").removePrefix("*.")
            if (m.isEmpty()) continue
            val cidr = Cidr.parse(m)
            if (cidr != null) nets += cidr else if ('/' !in m) domains += m
        }
        Compiled(domains, nets, e.target)
    }

    val isEmpty: Boolean get() = rules.isEmpty()

    /** The first matching rule's target (`DIRECT`, `BLOCK`, `DEFAULT` or a chain id), or null. */
    fun match(host: String): String? {
        val h = host.trim('[', ']').removeSuffix(".").lowercase()
        val ip = Cidr.literal(h)
        for (r in rules) {
            if (ip != null) {
                if (r.nets.any { it.contains(ip) }) return r.target
                continue
            }
            if (r.domains.any { h == it || h.endsWith(".$it") }) return r.target
        }
        return null
    }

    /** An IP network; addresses as bytes (4 or 16). */
    class Cidr(private val net: ByteArray, private val bits: Int) {
        fun contains(a: ByteArray): Boolean {
            if (a.size != net.size) return false
            var left = bits
            for (i in net.indices) {
                if (left <= 0) return true
                val mask = if (left >= 8) 0xff else (0xff shl (8 - left)) and 0xff
                if ((a[i].toInt() and mask) != (net[i].toInt() and mask)) return false
                left -= 8
            }
            return true
        }

        companion object {
            /** An IP literal's bytes (IPv4-mapped IPv6 as IPv4), never a DNS lookup; null if [s] isn't one. */
            fun literal(s: String): ByteArray? {
                val b = IpLiteral.parse(s) ?: return null
                if (b.size == 16 && (0..9).all { b[it].toInt() == 0 } && b[10].toInt() == -1 && b[11].toInt() == -1) return b.copyOfRange(12, 16)
                return b
            }

            fun parse(s: String): Cidr? {
                val (a, n) = if ('/' in s) s.substringBefore('/') to s.substringAfter('/').toIntOrNull() else s to null
                val b = literal(a) ?: return null
                val bits = n ?: (b.size * 8)
                if (bits < 0 || bits > b.size * 8) return null
                return Cidr(b, bits)
            }
        }
    }
}

/**
 * A typed rule entry → the stored entry, or null when it isn't a domain, IP or CIDR (shared/FORMAT.md → Rules,
 * vector `rules.json` → `normalize`). Used by the rule editor and again by [rulePlan], so the relay never gets a path,
 * URL or port (the iOS relay refused the whole table for one, B4).
 */
fun normalizeMatch(raw: String): String? {
    var s = raw.trim().lowercase()
    if (s.isEmpty()) return null
    Regex("^[a-z][a-z0-9+.-]*://").find(s)?.let { s = s.substring(it.range.last + 1) }
    // [v6]:port or [v6]
    if (s.startsWith("[")) {
        val end = s.indexOf(']')
        if (end < 0) return null
        val v6 = s.substring(1, end)
        return v6.takeIf { ':' in it && IpLiteral.parse(it)?.size == 16 }
    }
    // ip/prefix
    val slash = s.indexOf('/')
    if (slash > 0) {
        val a = s.substring(0, slash)
        val p = s.substring(slash + 1)
        val ip = IpLiteral.parse(a)
        if (ip != null && p.isNotEmpty() && p.all { it in '0'..'9' }) {
            return if (p.length <= 3 && p.toInt() <= ip.size * 8) "$a/${p.toInt()}" else null
        }
    }
    val cut = s.indexOfFirst { it == '/' || it == '?' || it == '#' }
    if (cut >= 0) s = s.substring(0, cut)
    val at = s.lastIndexOf('@')
    if (at >= 0) s = s.substring(at + 1)
    if (s.count { it == ':' } == 1) s = s.substringBefore(':')
    if (':' in s) return s.takeIf { IpLiteral.parse(it)?.size == 16 }
    s = s.removePrefix("*.").removePrefix(".").removeSuffix(".")
    if (s.isEmpty()) return null
    if (IpLiteral.parseV4(s) != null) return s
    val labels = s.split('.')
    if (labels.all { l -> l.isNotEmpty() && l.all { it in '0'..'9' } }) return null // 999.1.1.1 and the like
    val ok = labels.all { l ->
        l.length in 1..63 && !l.startsWith('-') && !l.endsWith('-') && l.all { it in 'a'..'z' || it in '0'..'9' || it == '-' || it == '_' }
    }
    return s.takeIf { ok }
}
