package dev.resproxy.vpn

import dev.resproxy.net.LanTargets
import java.math.BigInteger
import java.net.InetAddress

/** TUN routes. With LAN bypass, "everything" minus private/link-local/multicast ranges. */
object Routes {
    data class Route(val address: String, val prefix: Int)

    /**
     * Kept off the VPN with LAN bypass on. 198.18.0.0/15 (TUN, hev's fake-IP DNS) and 100.64.0.0/10 (tailnet peers) are
     * deliberately routed.
     */
    val LAN_V4 = listOf("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "224.0.0.0/4", "255.255.255.255/32")
    val LAN_V6 = listOf("fe80::/10", "fd00::/8", "ff00::/8")

    fun v4(bypassLan: Boolean) = if (bypassLan) complement(LAN_V4, 32) else listOf(Route("0.0.0.0", 0))
    /** Tailscale's IPv6 range sits inside fd00::/8 (LAN): routed explicitly so tailnet peers stay reachable. */
    val TAILNET_V6 = Route("fd7a:115c:a1e0::", 48)

    fun v6(bypassLan: Boolean) = if (bypassLan) complement(LAN_V6, 128) + TAILNET_V6 else listOf(Route("::", 0))

    /** The tailnet-only VPN (proxy off): Tailscale's ranges and nothing else. Its DNS server 100.100.100.100 is inside. */
    val TAILNET = listOf(Route("100.64.0.0", 10), TAILNET_V6)

    /**
     * Accepted tailnet subnet routes (`192.168.1.0/24`, `fd00:1::/64`) as TUN routes, masked; malformed ones dropped.
     * Added on top of the LAN-bypass complement (or the tailnet-only ranges), so those subnets reach the tailnet.
     */
    fun subnets(cidrs: Collection<String>): List<Route> = cidrs.mapNotNull { c ->
        runCatching {
            val (a, p) = c.trim().split('/').let { if (it.size == 2) it[0] to it[1].toInt() else return@mapNotNull null }
            val addr = InetAddress.getByName(a.also { require(LanTargets.isIpLiteral(it)) })
            val bits = addr.address.size * 8
            require(p in 1..bits)
            val v = BigInteger(1, addr.address).and(BigInteger.ONE.shiftLeft(bits).subtract(BigInteger.ONE).shiftRight(p).not())
            Route(format(v, bits), p)
        }.getOrNull()
    }.distinct()

    /** Smallest set of prefixes covering the whole address space except [excluded]. */
    fun complement(excluded: List<String>, bits: Int): List<Route> {
        val ex = excluded.map { parse(it) }
        val out = mutableListOf<Route>()
        fun walk(base: BigInteger, len: Int) {
            val size = BigInteger.ONE.shiftLeft(bits - len)
            val end = base + size
            var overlaps = false
            for ((eBase, eLen) in ex) {
                val eEnd = eBase + BigInteger.ONE.shiftLeft(bits - eLen)
                if (eBase <= base && end <= eEnd) return // fully excluded
                if (eBase < end && base < eEnd) overlaps = true
            }
            if (!overlaps) { out += Route(format(base, bits), len); return }
            walk(base, len + 1)
            walk(base + BigInteger.ONE.shiftLeft(bits - len - 1), len + 1)
        }
        walk(BigInteger.ZERO, 0)
        return out
    }

    private fun parse(cidr: String): Pair<BigInteger, Int> {
        val (a, p) = cidr.split('/')
        return BigInteger(1, InetAddress.getByName(a).address) to p.toInt()
    }

    private fun format(v: BigInteger, bits: Int): String {
        val raw = v.toByteArray().let { if (it.size > bits / 8) it.copyOfRange(it.size - bits / 8, it.size) else it }
        return InetAddress.getByAddress(ByteArray(bits / 8 - raw.size) + raw).hostAddress!!
    }
}
