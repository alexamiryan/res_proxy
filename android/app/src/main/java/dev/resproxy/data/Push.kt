package dev.resproxy.data

import dev.resproxy.net.X25519
import kotlinx.serialization.Serializable
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Config push (shared/FORMAT.md → Config push): all or parts of the setup sent to another install over the LAN or the
 * tailnet. The receiver shows a preview and applies it only when the user says so. Payloads hold passwords and keys:
 * never log them.
 */
enum class PushPart(val label: String, val hint: String) {
    PROVIDERS("Providers", "Proxy logins, ISP / mobile proxies, API tokens"),
    VPN("VPN", "VPN profiles and the Mullvad account (not its device)"),
    REPUTATION("IP reputation", "API keys and check / auto-rotate options"),
    TAILNET("Tailnet", "Auth key, coordination server, subnet routes"),
    CHAINS("Chains", "Saved chains and the DNS servers they use"),
    RULES("Site rules", "The whole list"),
    DNS("DNS", "Saved DNS servers and the default DNS"),
    PROTECTION("Protection", "Kill switch, reconnect, LAN bypass, keep IP, alerts, health"),
    CONNECTION("Connection", "Protocol, sessions, gateways, split tunnelling"),
}

@Serializable
data class PushPayload(
    val v: Int = 1,
    val createdAt: Long = 0,
    val from: String = "",
    val full: Boolean = false,
    /** [PushPart] names; unknown ones are ignored. */
    val parts: List<String> = emptyList(),
    val backup: BackupPayload = BackupPayload(),
    val tailnetAuthKey: String = "",
) {
    val partSet: Set<PushPart> get() = if (full) PushPart.entries.toSet() else parts.mapNotNull { n -> PushPart.entries.firstOrNull { it.name == n } }.toSet()

    fun encode(): String = json.encodeToString(serializer(), this)

    companion object {
        const val MAX_BYTES = 1 shl 20

        fun decode(text: String): PushPayload = json.decodeFromString(serializer(), text)

        /**
         * What a sender puts on the wire for [parts] (all with [full]): the settings sanitised, secrets only with their
         * part, never the Mullvad device.
         */
        fun build(from: String, everything: BackupPayload, authKey: String, parts: Set<PushPart>, full: Boolean, now: Long = System.currentTimeMillis()): PushPayload {
            val p = if (full) PushPart.entries.toSet() else parts
            val b = everything
            return PushPayload(
                createdAt = now, from = from, full = full, parts = PushPart.entries.filter { it in p }.map { it.name },
                backup = BackupPayload(
                    createdAt = now,
                    settings = b.settings.copy(wasConnected = false, sessionId = "", sessions = emptyMap(), proxyId = ""),
                    accounts = if (PushPart.PROVIDERS in p) b.accounts else emptyList(),
                    apiKeys = if (PushPart.REPUTATION in p) b.apiKeys else ApiKeys(),
                    vpnProfiles = if (PushPart.VPN in p) b.vpnProfiles else emptyList(),
                    mullvadNumber = if (PushPart.VPN in p) b.mullvadNumber else "",
                    mullvadDevice = null,
                ),
                tailnetAuthKey = if (PushPart.TAILNET in p) authKey else "",
            )
        }
    }
}

/** What a partial push changes, as pure functions of the receiver's current state (tested). */
object PushMerge {
    fun accounts(cur: List<Account>, pushed: List<Account>): List<Account> {
        val byProvider = pushed.associateBy { it.provider }
        val kept = cur.map { byProvider[it.provider] ?: it }
        return kept + pushed.filter { p -> cur.none { it.provider == p.provider } }.distinctBy { it.provider }
    }

    fun profiles(cur: List<VpnProfile>, pushed: List<VpnProfile>): List<VpnProfile> {
        val byId = pushed.associateBy { it.id }
        return cur.map { byId[it.id] ?: it } + pushed.filter { p -> cur.none { it.id == p.id } }.distinctBy { it.id }
    }

    private fun <T> upsert(cur: List<T>, pushed: List<T>, id: (T) -> String): List<T> {
        val byId = pushed.associateBy(id)
        return cur.map { byId[id(it)] ?: it } + pushed.filter { p -> cur.none { id(it) == id(p) } }.distinctBy(id)
    }

    /**
     * The settings after the settings parts of [push] ([PushPart.PROVIDERS] / [PushPart.VPN] only change stores, not
     * settings). Normalised and reconciled against [cur], as every save is.
     */
    fun settings(cur: AppSettings, push: PushPayload): AppSettings {
        val parts = push.partSet
        val p = push.backup.settings
        var s = cur
        if (PushPart.REPUTATION in parts) s = s.copy(recheckOnConnect = p.recheckOnConnect, autoRotate = p.autoRotate, rotateThreshold = p.rotateThreshold)
        if (PushPart.TAILNET in parts) s = s.copy(tailnet = s.tailnet.copy(controlUrl = p.tailnet.controlUrl, acceptRoutes = p.tailnet.acceptRoutes))
        if (PushPart.PROTECTION in parts) s = s.copy(
            killSwitch = p.killSwitch, autoConnect = p.autoConnect, bypassLan = p.bypassLan, keepIp = p.keepIp,
            balanceAlerts = p.balanceAlerts, lowTrafficMb = p.lowTrafficMb, lowDays = p.lowDays, healthIntervalSec = p.healthIntervalSec,
        )
        if (PushPart.CONNECTION in parts) s = s.copy(connection = p.connection)
        if (PushPart.DNS in parts) s = s.copy(dnsServers = upsert(s.dnsServers, p.dnsServers) { it.id }, dns = p.dns)
        if (PushPart.CHAINS in parts) {
            val used = p.chains.flatMap { it.dns.servers }.toSet()
            val servers = p.dnsServers.filter { it.id in used }
            val chains = p.chains.map { c -> keepingProxyId(c, s.chains) }
            s = s.copy(chains = upsert(s.chains, chains) { it.id }, dnsServers = upsert(s.dnsServers, servers) { it.id }, badIpAction = p.badIpAction)
        }
        if (PushPart.RULES in parts) s = s.copy(rules = p.rules)
        return s.reconcile(cur)
    }

    /** A proxy hop keeps this device's own ISP / mobile pick when the chain was here with the same product. */
    private fun keepingProxyId(c: Chain, mine: List<Chain>): Chain {
        val m = mine.firstOrNull { it.id == c.id }?.hop(HopKind.PROXY) ?: return c
        return c.copy(hops = c.hops.map { h ->
            if (h.hopKind == HopKind.PROXY && m.provider == h.provider && m.proxyType == h.proxyType) h.copy(proxyId = m.proxyId) else h
        })
    }

    /**
     * A full push's settings (then imported like a backup): the sender's, except what stays this device's own: its
     * sessions, its ISP / mobile pick in each chain it had, its tailnet name and inbound options, and whether the
     * tailnet is on (in the pushed active chain, unless that one needs it for an exit node). Same rule as iOS.
     */
    fun fullSettings(p: PushPayload, cur: AppSettings): AppSettings {
        var x = p.backup.settings.copy(wasConnected = false, sessionId = "", sessions = cur.sessions)
        x = x.copy(
            chains = x.chains.map { keepingProxyId(it, cur.chains) },
            tailnet = x.tailnet.copy(hostname = cur.tailnet.hostname, acceptInbound = cur.tailnet.acceptInbound, loopbackPorts = cur.tailnet.loopbackPorts, controlRpc = cur.tailnet.controlRpc),
        )
        val i = x.chains.indexOfFirst { it.id == x.activeChain }
        if (i >= 0 && x.chains[i].hop(HopKind.EXIT) == null) {
            x = x.copy(chains = x.chains.toMutableList().also { it[i] = it[i].copy(tailnet = cur.tailnet.enabled) })
        }
        return x.normalizeChains()
    }

    private fun hopSummary(c: Chain): String = c.hops.joinToString(" → ") { h ->
        when (h.hopKind) {
            HopKind.EXIT -> "exit node ${h.exitNodeName.ifEmpty { h.exitNode }}"
            HopKind.VPN -> "VPN ${h.vpn}"
            HopKind.PROXY -> "proxy ${h.provider.label}"
            null -> "?"
        }
    }.ifEmpty { "direct" }

    /** One line per part for the preview, from what the push carries. */
    fun summary(push: PushPayload): List<Pair<PushPart, String>> {
        val b = push.backup
        val s = b.settings
        return PushPart.entries.filter { it in push.partSet }.map { part ->
            part to when (part) {
                PushPart.PROVIDERS -> b.accounts.joinToString { a ->
                    a.provider.label + if (a.proxies.isNotEmpty()) " (${a.proxies.size} proxies)" else ""
                }.ifEmpty { "none" }
                PushPart.VPN -> listOfNotNull(
                    b.vpnProfiles.joinToString { it.name.ifEmpty { "Unnamed" } }.ifEmpty { null },
                    if (b.mullvadNumber.isNotEmpty()) "Mullvad account" else null,
                ).joinToString(" · ").ifEmpty { "none" }
                PushPart.REPUTATION -> {
                    val k = b.apiKeys
                    listOf("AbuseIPDB" to k.abuseIpDb, "IPQS" to k.ipqs, "proxycheck" to k.proxycheck, "ipapi.is" to k.ipapiIs, "Scamalytics" to k.scamalyticsKey)
                        .filter { it.second.isNotBlank() }.joinToString { it.first }.ifEmpty { "no API keys" }
                }
                PushPart.TAILNET -> listOfNotNull(
                    if (push.tailnetAuthKey.isNotEmpty()) "auth key" else "no auth key",
                    s.tailnet.controlUrl.ifEmpty { null },
                ).joinToString(" · ")
                PushPart.CHAINS -> s.chains.joinToString { it.name.ifEmpty { "Unnamed" } }.ifEmpty { "none" }
                PushPart.RULES -> if (s.rules.isEmpty()) "no rules (clears yours)" else "${s.rules.size} rule${if (s.rules.size == 1) "" else "s"}"
                PushPart.DNS -> "${s.dnsServers.size} server${if (s.dnsServers.size == 1) "" else "s"}, default ${s.dns.mode.lowercase()}"
                PushPart.PROTECTION -> "kill switch ${if (s.killSwitch) "on" else "off"}, reconnect ${if (s.autoConnect) "on" else "off"}"
                PushPart.CONNECTION -> "${s.connection.protocol}, split ${s.connection.splitMode.name.lowercase().replace('_', ' ')}"
            }
        }
    }

    /**
     * Things the user should know before applying: chains naming VPN profiles this device won't have, and everything
     * that sends traffic or logins somewhere new (shared/FORMAT.md → Config push → Preview, A8): gateway overrides,
     * chains replacing the active chain or changing its hops, DIRECT rules, DNS addresses / mode, the tailnet server.
     * [cur] = this device's settings now (null: only the VPN checks).
     */
    fun warnings(push: PushPayload, profiles: List<VpnProfile>, hasMullvad: Boolean, cur: AppSettings? = null): List<String> {
        val parts = push.partSet
        val s = push.backup.settings
        val out = mutableListOf<String>()
        if (cur != null) {
            if (PushPart.CONNECTION in parts) {
                s.connection.gateways.filter { (_, g) -> g.host.isNotBlank() || g.port != 0 }.forEach { (prov, g) ->
                    out += "${prov.label} logins will be sent to ${g.host.ifBlank { "the usual host" }}${if (g.port != 0) ":${g.port}" else ""} (gateway override)"
                }
            }
            if (push.full) {
                if (s.chains.isNotEmpty()) out += "Replaces your chains; the active one becomes “${s.chains.firstOrNull { it.id == s.activeChain }?.name ?: "?"}”"
            } else if (PushPart.CHAINS in parts) {
                val mine = cur.chains.firstOrNull { it.id == cur.activeChain }
                val pushed = s.chains.firstOrNull { it.id == cur.activeChain }
                if (mine != null && pushed != null && (pushed.hops != mine.hops || pushed.dns != mine.dns)) {
                    out += "Changes your active chain “${mine.name}”: ${hopSummary(pushed)}"
                }
            }
            if (PushPart.RULES in parts || push.full) {
                val direct = s.rules.filter { it.enabled && it.target == Rule.DIRECT && it.match.isNotEmpty() }
                if (direct.isNotEmpty()) out += "Sends these sites direct, with this phone's own IP: " +
                    direct.flatMap { it.match }.take(5).joinToString(", ") + if (direct.sumOf { it.match.size } > 5) " …" else ""
            }
            if (PushPart.DNS in parts || push.full) {
                val addrs = s.dnsServers.map { it.address }.filter { it.isNotBlank() }
                if (addrs.isNotEmpty()) out += "DNS servers: " + addrs.take(5).joinToString(", ")
                if (s.dns != cur.dns) out += "Default DNS becomes ${s.dns.mode.lowercase()}" +
                    if (s.dns.servers.isNotEmpty()) " (${s.dns.servers.map { id -> s.dnsServers.firstOrNull { it.id == id }?.address ?: id }.joinToString(", ")})" else ""
            }
            if ((PushPart.TAILNET in parts || push.full) && s.tailnet.controlUrl != cur.tailnet.controlUrl) {
                out += "Tailnet coordination server becomes ${s.tailnet.controlUrl.ifBlank { "Tailscale's" }}"
            }
        }
        if (PushPart.CHAINS !in parts) return out.distinct()
        val have = profiles.map { it.id }.toSet() + push.backup.vpnProfiles.map { it.id }
        val mullvad = hasMullvad || push.backup.mullvadNumber.isNotEmpty()
        return out + push.backup.settings.chains.mapNotNull { c ->
            val v = c.hop(HopKind.VPN)?.vpn ?: return@mapNotNull null
            val missing = when {
                v.startsWith("wg:") -> v.removePrefix("wg:") !in have
                v.startsWith("mullvad:") -> !mullvad
                else -> false
            }
            if (missing) "“${c.name}” uses a VPN this device doesn't have: include VPN too" else null
        }.distinct()
    }
}

/** The LAN session's crypto (shared/FORMAT.md → LAN transport; vector `push-lan.json`). */
class PushKeys(val private: ByteArray = ByteArray(32).also { SecureRandom().nextBytes(it) }) {
    val public: ByteArray = X25519.publicKey(private)

    fun shared(peer: ByteArray): ByteArray = X25519.scalarMult(private, peer)

    companion object {
        private const val INFO = "resproxy-push-v1"

        fun commit(senderPublic: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(senderPublic)

        fun code(receiverPublic: ByteArray, senderPublic: ByteArray): String = sixDigits("resproxy-push-code", receiverPublic, senderPublic)

        /**
         * The confirm code the sender shows and the receiver's user types before a payload is accepted (A8): it proves
         * the payload came from the device whose screen the user is looking at.
         */
        fun confirm(receiverPublic: ByteArray, senderPublic: ByteArray): String = sixDigits("resproxy-push-confirm", receiverPublic, senderPublic)

        private fun sixDigits(label: String, receiverPublic: ByteArray, senderPublic: ByteArray): String {
            val h = MessageDigest.getInstance("SHA-256").digest(label.toByteArray() + receiverPublic + senderPublic)
            val n = ByteBuffer.wrap(h, 0, 4).int.toLong() and 0xffffffffL
            return "%06d".format(java.util.Locale.ROOT, n % 1_000_000)
        }

        /** HKDF-SHA256(ikm = shared, salt = Rpub ‖ Spub, info, 32 bytes). */
        fun key(shared: ByteArray, receiverPublic: ByteArray, senderPublic: ByteArray): ByteArray =
            hkdf(shared, receiverPublic + senderPublic, INFO)

        /** QR pairing: HKDF-SHA256(ikm = shared, salt = secret ‖ Rqr ‖ Spub, info "resproxy-push-qr-v1", 32 bytes). */
        fun qrKey(shared: ByteArray, secret: ByteArray, receiverPublic: ByteArray, senderPublic: ByteArray): ByteArray =
            hkdf(shared, secret + receiverPublic + senderPublic, "resproxy-push-qr-v1")

        /** The id a QR code's receiver advertises over Bluetooth: SHA-256(Rqr)[0..4] as hex. */
        fun bleId(receiverPublic: ByteArray): String =
            MessageDigest.getInstance("SHA-256").digest(receiverPublic).copyOf(4).joinToString("") { "%02x".format(it) }

        private fun hkdf(ikm: ByteArray, salt: ByteArray, info: String): ByteArray {
            val mac = Mac.getInstance("HmacSHA256")
            mac.init(SecretKeySpec(salt, "HmacSHA256"))
            val prk = mac.doFinal(ikm)
            mac.init(SecretKeySpec(prk, "HmacSHA256"))
            return mac.doFinal(info.toByteArray() + byteArrayOf(1)).copyOf(32)
        }

        fun seal(key: ByteArray, iv: ByteArray, plain: ByteArray): ByteArray = cipher(Cipher.ENCRYPT_MODE, key, iv).doFinal(plain)

        fun open(key: ByteArray, iv: ByteArray, data: ByteArray): ByteArray = cipher(Cipher.DECRYPT_MODE, key, iv).doFinal(data)

        private fun cipher(mode: Int, key: ByteArray, iv: ByteArray) = Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(mode, SecretKeySpec(key, "AES"), GCMParameterSpec(128, iv))
            updateAAD(INFO.toByteArray())
        }

        fun b64(b: ByteArray): String = Base64.getEncoder().encodeToString(b)
        fun unb64(s: String): ByteArray = Base64.getDecoder().decode(s)
    }
}

/**
 * A pairing QR code's link (shared/FORMAT.md → QR pairing): `resproxy://push?v=1&n=…&p=…&k=…&s=…&a=host:port,…&b=1`.
 * [key] and [secret] are the receiver's window key and secret; [addrs] its LAN listener; [ble] = it advertises over
 * Bluetooth too.
 */
data class PushQr(val name: String, val platform: String, val key: ByteArray, val secret: ByteArray, val addrs: List<String>, val ble: Boolean) {
    val bleId: String get() = PushKeys.bleId(key)

    fun link(): String = buildString {
        append("resproxy://push?v=1&n=").append(enc(name)).append("&p=").append(enc(platform))
        append("&k=").append(b64u(key)).append("&s=").append(b64u(secret))
        append("&a=").append(addrs.joinToString(",") { enc(it).replace("%3A", ":") })
        if (ble) append("&b=1")
    }

    override fun equals(other: Any?) = other is PushQr && name == other.name && platform == other.platform &&
        key.contentEquals(other.key) && secret.contentEquals(other.secret) && addrs == other.addrs && ble == other.ble
    override fun hashCode() = name.hashCode() * 31 + key.contentHashCode()

    companion object {
        /** Null unless [link] is a resproxy://push link with a 32-byte key and a 16-byte secret. */
        fun parse(link: String): PushQr? {
            val t = link.trim()
            if (!t.startsWith("resproxy://push?", ignoreCase = true)) return null
            val q = t.substringAfter('?').split('&').mapNotNull { kv ->
                val i = kv.indexOf('=')
                if (i <= 0) null else kv.substring(0, i) to runCatching { dec(kv.substring(i + 1)) }.getOrNull()
            }.filter { it.second != null }.associate { it.first to it.second!! }
            val key = q["k"]?.let { runCatching { unb64u(it) }.getOrNull() }?.takeIf { it.size == 32 } ?: return null
            val secret = q["s"]?.let { runCatching { unb64u(it) }.getOrNull() }?.takeIf { it.size == 16 } ?: return null
            return PushQr(
                name = q["n"].orEmpty().take(64), platform = q["p"].orEmpty(), key = key, secret = secret,
                addrs = q["a"].orEmpty().split(',').map { it.trim() }.filter(::lanAddress).take(8),
                ble = q["b"] == "1",
            )
        }

        /**
         * A pairing link's `a=` entry the sender may connect to: a private or link-local IPv4 `host:port` (10/8,
         * 172.16/12, 192.168/16, 169.254/16), port 1–65535. Anything else (public, CGNAT, loopback, IPv6, names) is
         * dropped, so a link from a web page can't send the config to a server on the internet (A1).
         */
        fun lanAddress(a: String): Boolean {
            val i = a.lastIndexOf(':')
            if (i <= 0) return false
            val port = a.substring(i + 1).takeIf { it.isNotEmpty() && it.length <= 5 && it.all(Char::isDigit) }?.toInt() ?: return false
            if (port !in 1..65535) return false
            val b = dev.resproxy.net.IpLiteral.parseV4(a.substring(0, i)) ?: return false
            val x = b[0].toInt() and 0xff
            val y = b[1].toInt() and 0xff
            return x == 10 || (x == 172 && y in 16..31) || (x == 192 && y == 168) || (x == 169 && y == 254)
        }

        private fun enc(s: String) = java.net.URLEncoder.encode(s, "UTF-8").replace("+", "%20")
        private fun dec(s: String) = java.net.URLDecoder.decode(s.replace("+", "%2B"), "UTF-8")
        private fun b64u(b: ByteArray) = Base64.getUrlEncoder().withoutPadding().encodeToString(b)
        private fun unb64u(s: String) = Base64.getUrlDecoder().decode(s.trimEnd('='))
    }
}
