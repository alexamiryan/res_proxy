package dev.resproxy.net

import dev.resproxy.provider.Endpoint
import dev.resproxy.data.Protocol
import org.json.JSONArray
import org.json.JSONObject
import java.io.IOException
import java.security.SecureRandom

/**
 * The Go chain engine (native/wgbridge/engine.go): builds a chain (tailnet exit node, WireGuard VPN, proxy; any of them,
 * in that order) and serves it as a SOCKS5 proxy on 127.0.0.1 with a random login ([endpoint]). The relays reach the
 * internet only through it. The port stays across rebuilds; while no chain runs, every connection is refused.
 *
 * Its SOCKS5 replies: 1–8 = the last hop couldn't reach the target ([SocksRefusedException], not a broken chain),
 * 0x81 = the proxy refused the login ([ProxyAuthException]), 0x80 = a hop failed ([lastError] has the text).
 */
object ChainEngine {
    const val REPLY_HOP = 0x80
    const val REPLY_AUTH = 0x81

    /** One spec hop; the JSON shape of `chain.Hop`. */
    sealed class Hop {
        data class Exit(val node: String) : Hop()
        /** wg-quick text, endpoint already an IP. */
        data class Vpn(val wgQuick: String) : Hop()
        data class Proxy(val ep: Endpoint) : Hop()
    }

    private val user = token(16)
    private val pass = token(24)

    @Volatile var port = 0
        private set

    /** Where the relays connect: the front, with its login. */
    val endpoint: Endpoint get() = Endpoint("127.0.0.1", port, Protocol.SOCKS5, user, pass)

    @Volatile var running = false
        private set

    /** Starts [hops] (replacing the running chain; its connections close). Throws with the hop's error. */
    fun start(hops: List<Hop>, dns: List<String> = emptyList()) {
        if (!WireGuard.available) throw IOException("The chain engine isn't included in this build")
        val spec = JSONObject().put("hops", JSONArray().apply { hops.forEach { put(it.json()) } })
        if (dns.isNotEmpty()) spec.put("dns", JSONArray(dns))
        val out = JSONObject(nativeStart(JSONObject().put("user", user).put("pass", pass).put("spec", spec).toString()))
        out.optInt("port").takeIf { it > 0 }?.let { port = it }
        val err = out.optString("error")
        running = err.isEmpty()
        if (err.isNotEmpty()) throw ChainException(err, out.optString("code"))
    }

    fun stop() {
        if (WireGuard.available && running) nativeStop()
        running = false
    }

    data class Status(
        val running: Boolean,
        val kinds: List<String>,
        /** Unix seconds of the VPN hop's last handshake, null = none (yet) or no VPN hop. */
        val handshakeAt: Long?,
        /** Proxy handshake time through the hops before it (EWMA), null = no sample yet. */
        val rttMs: Long?,
        val lastError: String,
        val lastCode: String,
    )

    fun status(): Status {
        if (!WireGuard.available) return Status(false, emptyList(), null, null, "", "")
        val o = runCatching { JSONObject(nativeStatus()) }.getOrElse { JSONObject() }
        val kinds = o.optJSONArray("kinds")?.let { a -> (0 until a.length()).map { a.getString(it) } }.orEmpty()
        return Status(
            running = o.optBoolean("running"),
            kinds = kinds,
            handshakeAt = o.optLong("handshakeAt").takeIf { it > 0 },
            rttMs = o.optLong("rttMs").takeIf { it > 0 },
            lastError = o.optString("lastError"),
            lastCode = o.optString("lastCode"),
        )
    }

    /** Unix time (s) of the VPN hop's last handshake, or null. */
    fun handshakeAt(): Long? = if (running) status().handshakeAt else null

    /** ICMP round trip through the VPN hop to [ip] (e.g. the VPN's DNS server), or null. */
    fun ping(ip: String): Long? {
        if (!running || !WireGuard.available) return null
        return nativePing(ip).takeIf { it >= 0 }?.toLong()
    }

    /** The front's reply [code] as the exception the relays and the health loop act on. */
    fun replyError(code: Int, target: String): IOException = when (code) {
        in 1..8 -> SocksRefusedException("$target: ${socksText(code)}", code)
        REPLY_AUTH -> ProxyAuthException(status().lastError.ifEmpty { "The proxy refused the username/password" })
        else -> ChainException(status().lastError.ifEmpty { "The connection chain isn't working" }, status().lastCode)
    }

    private fun socksText(code: Int) = when (code) {
        1 -> "general failure"; 2 -> "not allowed by ruleset"; 3 -> "network unreachable"
        4 -> "host unreachable"; 5 -> "connection refused"; 6 -> "TTL expired"
        7 -> "command not supported"; else -> "address type not supported"
    }

    private fun Hop.json(): JSONObject = when (this) {
        is Hop.Exit -> JSONObject().put("kind", "EXIT").put("exitNode", node)
        is Hop.Vpn -> JSONObject().put("kind", "VPN").put("wg", wgQuick)
        is Hop.Proxy -> JSONObject().put("kind", "PROXY").put(
            "proxy", JSONObject().put("host", ep.host).put("port", ep.port).put("protocol", ep.protocol.name)
                .put("username", ep.username).put("password", ep.password),
        )
    }

    private fun token(n: Int): String {
        val r = SecureRandom()
        val abc = "abcdefghijklmnopqrstuvwxyz0123456789"
        return (1..n).map { abc[r.nextInt(abc.length)] }.joinToString("")
    }

    @JvmStatic private external fun nativeStart(args: String): String
    @JvmStatic private external fun nativeStop()
    @JvmStatic private external fun nativeStatus(): String
    @JvmStatic private external fun nativePing(target: String): Int
}

/** A hop of the chain failed; [code] is the engine's ("auth", "vpn", "exit", "unsupported", "" = other). */
class ChainException(message: String, val code: String = "") : IOException(message)
