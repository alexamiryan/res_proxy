package dev.resproxy.net

import dev.resproxy.data.Protocol
import dev.resproxy.provider.Endpoint
import kotlinx.serialization.Serializable
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.json.Json
import java.io.IOException
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.NetworkInterface
import java.net.Socket

/**
 * How the relays send tailnet targets around the residential proxy. Asked for every app connection before the traffic
 * gate, the LAN check and the proxy: tailnet traffic is not internet traffic and never uses the exit IP.
 */
/**
 * Site rules for the relays (the service's RuleRunner): which rule a target matches, and the rule chains. Rule traffic
 * skips the active chain's gate, never falls back to it, is counted in [up] / [down] (not proxy usage) and survives
 * the active chain's rotations.
 */
interface RuleRoute {
    /** null = no rule (the active chain); else `DIRECT`, `BLOCK` or a chain id. */
    fun target(host: String): String?
    /** Through rule chain [id] once its IP passed; [SocksRefusedException] (2) while it isn't built or is blocked. */
    fun openChain(id: String, host: String, port: Int): Socket
    val up: java.util.concurrent.atomic.AtomicLong
    val down: java.util.concurrent.atomic.AtomicLong
}

interface TailnetRoute {
    /** Whether [host] (IP literal or name) is a tailnet target. */
    fun matches(host: String): Boolean
    /** Connects through the tailnet; a [SocksRefusedException] / IOException when the device can't be reached. */
    fun open(host: String, port: Int): Socket
}

/** Tailnet node status, as reported by the Go side. */
@Serializable
data class TailnetStatus(
    val state: String = "",
    val authUrl: String = "",
    val ips: List<String> = emptyList(),
    val dnsName: String = "",
    val magicDnsSuffix: String = "",
    val keyExpiry: Long = 0,
    val peers: List<TailnetPeer> = emptyList(),
    /** Accepted subnet routes of all devices (CIDRs, sorted); empty unless routes are accepted. */
    val routes: List<String> = emptyList(),
    val socksPort: Int = 0,
    val error: String = "",
    val inboundConns: Long = 0,
    val outboundConns: Long = 0,
    /**
     * Dials to known devices that failed since the last one that worked, to how many addresses, the last error and when
     * the first of them failed (unix ms, 0 = none): see [dev.resproxy.vpn.DialWatch].
     */
    val dialFails: Long = 0,
    val dialFailTargets: Int = 0,
    val dialError: String = "",
    val dialFailingAt: Long = 0,
    /** The exit node this node uses ("" = none) and whether internet traffic would go through it now. */
    val exitNode: String = "",
    val exitReady: Boolean = false,
    /** Chains the user's other devices sent, waiting for [Tailnet.takeShares]. */
    val inbox: Int = 0,
    /** Configs other devices pushed, waiting for [Tailnet.takePushes]; the push listener is open. */
    val pushes: Int = 0,
    val acceptingPushes: Boolean = false,
    /** The tailnet's DNS settings (admin console): global nameservers and split-DNS domains (DNS "Tailnet"). */
    val dnsServers: List<String> = emptyList(),
    val dnsDomains: List<String> = emptyList(),
) {
    val running: Boolean get() = state == "Running"
    val needsLogin: Boolean get() = state == "NeedsLogin" || state == "NeedsMachineAuth"
}

/** A chain another of the user's devices sent (a resproxy://chain link; may hold a VPN key: never log [text]). */
/** A config another device pushed ([data] = the payload JSON, with secrets). */
@Serializable
data class TailnetPush(val from: String = "", val own: Boolean = false, val data: String = "", val at: Long = 0)

/** A device with its push window open. */
@Serializable
data class TailnetPushTarget(val addr: String = "", val device: String = "", val name: String = "", val platform: String = "", val os: String = "")

@Serializable
data class TailnetShare(val from: String = "", val text: String = "", val at: Long = 0)

/** A device that can be the exit node (an EXIT hop): own devices, or Mullvad's with the tailnet's Mullvad add-on. */
@Serializable
data class TailnetExitNode(
    val id: String = "",
    val name: String = "",
    val dnsName: String = "",
    val online: Boolean = false,
    val os: String = "",
    val selected: Boolean = false,
    val mullvad: Boolean = false,
    val country: String = "",
    val countryCode: String = "",
    val city: String = "",
    val cityCode: String = "",
    val priority: Int = 0,
) {
    val label: String get() = if (mullvad) listOf(city, country).filter { it.isNotEmpty() }.joinToString(", ").ifEmpty { name }
        else dnsName.substringBefore('.').ifEmpty { name }
}

/** Mullvad's exit nodes grouped as Tailscale's app shows them (countries, then cities), as on iOS (`ExitGroup`). */
data class ExitGroup(val name: String, val code: String, val nodes: List<TailnetExitNode>) {
    /** The node Tailscale picks for a place: online, then the highest Mullvad priority. */
    val best: TailnetExitNode? get() = nodes.firstOrNull()

    companion object {
        private fun ordered(ns: List<TailnetExitNode>) =
            ns.sortedWith(compareBy<TailnetExitNode>({ !it.online }, { -it.priority }, { it.name }))

        fun countries(nodes: List<TailnetExitNode>): List<ExitGroup> = nodes.filter { it.mullvad }.groupBy { it.country }
            .map { (c, ns) -> ExitGroup(c.ifEmpty { "Other" }, ns.first().countryCode, ordered(ns)) }
            .sortedBy { it.name.lowercase() }

        fun cities(nodes: List<TailnetExitNode>): List<ExitGroup> = nodes.groupBy { it.city }
            .map { (c, ns) -> ExitGroup(c.ifEmpty { "Other" }, ns.first().cityCode, ordered(ns)) }
            .sortedBy { it.name.lowercase() }

        /** The country's flag from its ISO code ("" when it isn't one). */
        fun flag(code: String): String {
            val up = code.uppercase()
            if (up.length != 2 || !up.all { it in 'A'..'Z' }) return ""
            return up.map { String(Character.toChars(0x1F1E6 + (it - 'A'))) }.joinToString("")
        }
    }
}

@Serializable
private data class ExitNodeList(val nodes: List<TailnetExitNode> = emptyList(), val error: String = "")

@Serializable
data class TailnetPeer(
    val hostname: String = "",
    val dnsName: String = "",
    val ips: List<String> = emptyList(),
    val online: Boolean = false,
    val os: String = "",
    /** Subnets this device routes for us (accepted routes only). */
    val routes: List<String> = emptyList(),
    /** An exit node from the tailnet's Mullvad add-on: listed apart from own devices. */
    val mullvad: Boolean = false,
) {
    /** The name to type on the phone: the first label of the MagicDNS name. */
    val shortName: String get() = dnsName.substringBefore('.').ifEmpty { hostname }
}

/**
 * ResProxy's own Tailscale node (tsnet in libwgbridge.so: userspace, no TUN), so the phone is in the tailnet without the
 * Tailscale app. Outbound: the relay hands tailnet targets to the node's SOCKS5 front, which only dials peers. Inbound:
 * peers' TCP connections go to local listeners. Its lifecycle is separate from the proxy tunnel's (see
 * [dev.resproxy.vpn.TailnetController]).
 */
object Tailnet : TailnetRoute {
    val available: Boolean get() = WireGuard.available

    private val json = Json { ignoreUnknownKeys = true; coerceInputValues = true; explicitNulls = false }
    @Volatile private var socks: Pair<Int, String>? = null

    @Volatile var running = false
        private set

    /** Starts the node; returns an error message or null. */
    fun start(
        dir: String, hostname: String, authKey: String, controlUrl: String, stateKeyHex: String,
        localAddr: String, loopbackPorts: Collection<Int>, acceptRoutes: Boolean,
    ): String? {
        if (!available) return "Tailnet isn't included in this build"
        val err = nativeStart(dir, hostname, authKey, controlUrl, stateKeyHex, localAddr, loopbackPorts.joinToString(","), acceptRoutes)
        if (err.isNotEmpty()) { running = false; socks = null; return err }
        socks = nativeSocks().split(':', limit = 2).takeIf { it.size == 2 }?.let { (p, pw) -> p.toInt() to pw }
        running = true
        return null
    }

    fun stop() {
        if (available && running) nativeStop()
        running = false
        socks = null
    }

    /** Removes this device from the tailnet and stops the node; returns an error message or null. */
    fun logout(): String? {
        if (!available) return null
        val err = nativeLogout()
        running = false
        socks = null
        return err.ifEmpty { null }
    }

    fun status(): TailnetStatus? {
        if (!available || !running) return null
        val s = nativeStatus()
        if (s.isEmpty()) return null
        return runCatching { json.decodeFromString(TailnetStatus.serializer(), s) }.getOrNull()
    }

    override fun matches(host: String): Boolean = running && nativeIsTailnetHost(host)

    /** Devices that can be the exit node; throws with the reason when there's no list. */
    fun exitNodes(): List<TailnetExitNode> {
        if (!available || !running) throw IOException("The tailnet isn't running")
        val r = json.decodeFromString(ExitNodeList.serializer(), nativeExitNodes())
        if (r.error.isNotEmpty()) throw IOException(r.error)
        return r.nodes
    }

    /** Sets this node's exit node ("" = none); only this node's own setting. Returns an error message or null. */
    fun setExitNode(id: String): String? {
        if (!available || !running) return "The tailnet isn't running"
        return nativeSetExitNode(id).ifEmpty { null }
    }

    /** Sends a resproxy://chain link to one of the user's devices running ResProxy; null = delivered, else why not. */
    fun sendShare(peer: String, text: String): String? {
        if (!available || !running) return "The tailnet isn't running"
        return nativeSendShare(peer, text).ifEmpty { null }
    }

    /** Opens the config-push window until [untilMs] (0 = closes it); the node closes it itself then. Null = done. */
    fun acceptPushes(untilMs: Long, name: String): String? {
        if (!available || !running) return "The tailnet isn't running"
        return nativeAcceptPushes(untilMs, name, "android").ifEmpty { null }
    }

    /** Configs other devices pushed since the last call (hold secrets: never log [TailnetPush.data]). */
    fun takePushes(): List<TailnetPush> {
        if (!available || !running) return emptyList()
        return runCatching { json.decodeFromString(ListSerializer(TailnetPush.serializer()), nativeTakePushes()) }.getOrDefault(emptyList())
    }

    /** Devices of the tailnet whose push window is open (takes a few seconds). */
    fun pushTargets(): List<TailnetPushTarget> {
        if (!available || !running) return emptyList()
        return runCatching { json.decodeFromString(ListSerializer(TailnetPushTarget.serializer()), nativePushTargets()) }.getOrDefault(emptyList())
    }

    /** Pushes a config payload to a device; null = delivered, else why not. */
    fun sendPush(peer: String, data: String): String? {
        if (!available || !running) return "The tailnet isn't running"
        return nativeSendPush(peer, data).ifEmpty { null }
    }

    /** Chains other devices sent since the last call. */
    fun takeShares(): List<TailnetShare> {
        if (!available || !running) return emptyList()
        return runCatching { json.decodeFromString(ListSerializer(TailnetShare.serializer()), nativeTakeShares()) }.getOrDefault(emptyList())
    }

    /** Internet traffic would go through the exit node now. */
    fun exitReady(): Boolean = available && running && nativeExitReady()

    /** Round trip to the exit node (ms), or null. */
    fun pingExit(): Long? = if (available && running) nativePingExit().takeIf { it >= 0 }?.toLong() else null

    /** For DNS: a tailnet name's IPs (empty: no such device), or null when [name] isn't a tailnet name. */
    fun lookup(name: String): List<InetAddress>? {
        if (!available || !running) return null
        val r = nativeLookup(name)
        if (r.isEmpty()) return null
        return r.removePrefix("=").split(' ').filter { it.isNotEmpty() }.mapNotNull { runCatching { InetAddress.getByName(it) }.getOrNull() }
    }

    override fun open(host: String, port: Int): Socket {
        val (p, pw) = socks ?: throw SocksRefusedException("Tailnet is not running", 4)
        return Socks5Client.connect(Endpoint("127.0.0.1", p, Protocol.SOCKS5, SOCKS_USER, pw), host, port, 15_000)
    }

    /** Reports the phone's interfaces (Go can't list them on Android 11+), leaving out the VPN's own TUN. */
    fun reportInterfaces(tunAddresses: Set<String>) {
        if (!available) return
        val list = runCatching { NetworkInterface.getNetworkInterfaces()?.toList().orEmpty() }.getOrDefault(emptyList())
        nativeSetInterfaces(interfaceSpec(list.mapNotNull { nif ->
            runCatching {
                Iface(
                    nif.name, nif.index, nif.mtu, nif.isUp, nif.isLoopback, nif.isPointToPoint, nif.supportsMulticast(),
                    nif.interfaceAddresses.mapNotNull { a -> a.address?.let { it to a.networkPrefixLength.toInt() } },
                )
            }.getOrNull()
        }, tunAddresses))
    }

    fun networkChanged() {
        if (available && running) nativeNetworkChanged()
    }

    /**
     * The light Direct VPN with DNS "tailnet": [query] answered by the node and the tailnet's nameservers (asked
     * directly); null when the tailnet has no nameserver for it (or isn't running), so the network's DNS answers.
     */
    fun dnsQuery(query: ByteArray): ByteArray? {
        if (!available || !running) return null
        val out = runCatching { nativeDnsQuery(java.util.Base64.getEncoder().encodeToString(query)) }.getOrNull()
        return out?.takeIf { it.isNotEmpty() }?.let { java.util.Base64.getDecoder().decode(it) }
    }

    /** The underlying network's interface (not the VPN's). tsnet only sees a switch as one that needs new sockets and
     *  paths when the default interface changes, and on Android it can't find it by itself (as Tailscale's app does). */
    fun setDefaultInterface(name: String?) {
        if (available && !name.isNullOrEmpty()) nativeSetDefaultInterface(name)
    }

    data class Iface(
        val name: String, val index: Int, val mtu: Int, val up: Boolean, val loopback: Boolean, val p2p: Boolean,
        val multicast: Boolean, val addresses: List<Pair<InetAddress, Int>>,
    )

    /** One line per interface: `name index mtu flags addr/prefix…` (see SetInterfaces in internal/tailnet). */
    internal fun interfaceSpec(list: List<Iface>, tunAddresses: Set<String>): String = list
        .filter { i -> i.addresses.none { (a, _) -> a.hostAddress?.substringBefore('%') in tunAddresses } }
        .joinToString("\n") { i ->
            val flags = buildString {
                if (i.up) append('u'); if (i.loopback) append('l'); if (i.p2p) append('p'); if (i.multicast) append('m')
            }.ifEmpty { "-" }
            val addrs = i.addresses.mapNotNull { (a, prefix) ->
                when (a) {
                    is Inet4Address, is Inet6Address -> "${a.hostAddress!!.substringBefore('%')}/$prefix"
                    else -> null
                }
            }
            (listOf(i.name, i.index.toString(), i.mtu.toString(), flags) + addrs).joinToString(" ")
        }

    /** Tailscale's address ranges: 100.64.0.0/10 and fd7a:115c:a1e0::/48. Only IP literals; names need the node. */
    fun inRange(host: String): Boolean {
        val h = host.removeSurrounding("[", "]")
        val a = IpLiteral.address(h) ?: return false
        val b = a.address
        return when (a) {
            is Inet4Address -> (b[0].toInt() and 0xff) == 100 && (b[1].toInt() and 0xc0) == 64
            is Inet6Address -> b.size == 16 && b[0] == 0xfd.toByte() && b[1] == 0x7a.toByte() && b[2] == 0x11.toByte() &&
                b[3] == 0x5c.toByte() && b[4] == 0xa1.toByte() && b[5] == 0xe0.toByte()
            else -> false
        }
    }

    /**
     * While the tailnet is on but not (yet) running: tailnet targets fail fast (reply 4) instead of going to the proxy
     * or the LAN: addresses in the tailnet ranges, and the names the node last had (A10): `*.<MagicDNS suffix>` and
     * bare device names, case-insensitive, a trailing dot ignored.
     */
    class Down(suffix: String = "", names: Collection<String> = emptyList()) : TailnetRoute {
        private val suffix = suffix.trim().trimEnd('.').lowercase()
        private val names = names.map { it.trim().trimEnd('.').lowercase() }.filter { it.isNotEmpty() }.toSet()

        override fun matches(host: String): Boolean {
            if (inRange(host)) return true
            val h = host.trim().removeSurrounding("[", "]").trimEnd('.').lowercase()
            if (h.isEmpty()) return false
            if (suffix.isNotEmpty() && (h == suffix || h.endsWith(".$suffix"))) return true
            return h in names
        }

        override fun open(host: String, port: Int): Socket = throw SocksRefusedException("Tailnet is not connected", 4)

        companion object {
            /** Before the node ever ran: tailnet addresses only. */
            val EMPTY = Down()
        }
    }

    /**
     * While the node runs: what it knows, or the names it last had. A node that just started or needs a login has no
     * devices yet, and their names went to the proxy or the LAN then (F2); they are refused (reply 4) until it knows them.
     */
    class Running(private val node: TailnetRoute, private val last: Down) : TailnetRoute {
        override fun matches(host: String) = node.matches(host) || last.matches(host)
        override fun open(host: String, port: Int): Socket = (if (node.matches(host)) node else last).open(host, port)
    }

    fun setControlEnabled(enabled: Boolean) {
        if (available && running) nativeSetControlEnabled(enabled)
    }

    @JvmStatic private external fun nativeSetControlEnabled(enabled: Boolean)

    fun controlExchange(snapshot: String, id: String, result: String): String =
        if (available && running) nativeControlExchange(snapshot, id, result) else ""

    @JvmStatic private external fun nativeControlExchange(snapshot: String, id: String, result: String): String

    /** The active provider's location catalog for the RPC's read-only `/v1/locations` (public data, no account details). */
    fun controlLocations(catalog: String) {
        if (available && running) nativeControlLocations(catalog)
    }

    @JvmStatic private external fun nativeControlLocations(catalog: String)

    const val SOCKS_USER = "tailnet"
    /** DNS server of the tailnet-only VPN (Tailscale's own, inside 100.64/10): answered by [TailnetDns]. */
    const val DNS = "100.100.100.100"

    @JvmStatic private external fun nativeStart(
        dir: String, hostname: String, authKey: String, controlUrl: String, stateKey: String, localAddr: String, loopbackPorts: String,
        acceptRoutes: Boolean,
    ): String
    @JvmStatic private external fun nativeStop()
    @JvmStatic private external fun nativeLogout(): String
    @JvmStatic private external fun nativeStatus(): String
    @JvmStatic private external fun nativeIsTailnetHost(host: String): Boolean
    @JvmStatic private external fun nativeSocks(): String
    @JvmStatic private external fun nativeLookup(name: String): String
    @JvmStatic private external fun nativeSetInterfaces(spec: String)
    @JvmStatic private external fun nativeNetworkChanged()
    @JvmStatic private external fun nativeSetDefaultInterface(name: String)
    @JvmStatic private external fun nativeDnsQuery(query: String): String
    @JvmStatic private external fun nativeExitNodes(): String
    @JvmStatic private external fun nativeSetExitNode(id: String): String
    @JvmStatic private external fun nativeExitReady(): Boolean
    @JvmStatic private external fun nativePingExit(): Int
    @JvmStatic private external fun nativeSendShare(peer: String, text: String): String
    @JvmStatic private external fun nativeTakeShares(): String
    @JvmStatic private external fun nativeAcceptPushes(until: Long, name: String, platform: String): String
    @JvmStatic private external fun nativeTakePushes(): String
    @JvmStatic private external fun nativePushTargets(): String
    @JvmStatic private external fun nativeSendPush(peer: String, data: String): String
}
