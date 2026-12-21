package dev.resproxy.data

import dev.resproxy.net.WireGuardConfig
import dev.resproxy.provider.Providers
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.util.Base64

// What a pasted text, an opened file or a resproxy:// link holds (Settings → Import), and the chain share link
// (shared/FORMAT.md → Chain links). Ported from iOS (ResProxyCore Imports.swift); shared/test-vectors/chain-links.json.

sealed interface ImportContent {
    /** A wg-quick config (a VPN profile). */
    data class WireGuard(val config: String, val name: String) : ImportContent
    /** Proxy lines (`host:port:user:pass`, URLs, …), for an account's ISP / mobile list. */
    data class Proxies(val text: String, val count: Int) : ImportContent
    /** A chain someone shared (resproxy://chain?d=…). */
    data class Chain(val share: ChainShare) : ImportContent
    /** An encrypted ResProxy backup (Settings → Backup & transfer imports it). */
    data class Backup(val text: String) : ImportContent
    data object Unknown : ImportContent
}

object Importer {
    fun classify(raw: String, name: String = ""): ImportContent {
        val text = raw.trim()
        if (text.isEmpty()) return ImportContent.Unknown
        ChainShare.parse(text)?.let { return ImportContent.Chain(it) }
        if (text.startsWith("resproxy-backup-v1:")) return ImportContent.Backup(text)
        if ("[Interface]" in text && runCatching { WireGuardConfig.parse(text) }.isSuccess) {
            return ImportContent.WireGuard(text, name.ifEmpty { wireguardName(text) })
        }
        val n = Providers.parseProxyList(text, Provider.IPROYAL, ProxyType.ISP).size
        if (n > 0) return ImportContent.Proxies(text, n)
        return ImportContent.Unknown
    }

    /** A name for a pasted config: its endpoint host's first label, e.g. "nl-ams-wg-001". */
    fun wireguardName(config: String): String {
        for (line in config.lines()) {
            val l = line.trim()
            if (!l.lowercase().startsWith("endpoint")) continue
            val v = l.substringAfter('=', "").trim()
            val host = if (v.startsWith("[")) v.drop(1).substringBefore(']') else v.substringBefore(':')
            if (host.isNotEmpty()) return host.substringBefore('.')
        }
        return "VPN"
    }
}

/**
 * A chain as a link: `resproxy://chain?d=<base64url(JSON)>`. The VPN profile's config (its private key) travels only
 * when the sender ticks it; Mullvad hops carry the place only (each install uses its own Mullvad device).
 */
@Serializable
data class ChainShare(val v: Int = 1, val chain: Chain, val vpnProfile: VpnProfile? = null) {
    val link: String
        get() = PREFIX + Base64.getUrlEncoder().withoutPadding().encodeToString(json.encodeToString(serializer(), this).toByteArray())

    companion object {
        const val PREFIX = "resproxy://chain?d="
        private val json = Json { ignoreUnknownKeys = true; encodeDefaults = true }

        fun parse(text: String): ChainShare? {
            val t = text.trim()
            if (!t.lowercase().startsWith(PREFIX)) return null
            val b64 = t.substring(PREFIX.length).substringBefore('&').replace('+', '-').replace('/', '_').trimEnd('=')
            return runCatching {
                json.decodeFromString(serializer(), String(Base64.getUrlDecoder().decode(b64)))
            }.getOrNull()
        }
    }
}

/**
 * The share link's content for chain [c]: saved DNS servers become their addresses, a static proxy pick is dropped
 * (the receiver picks its own), [profile] = the VPN hop's profile when the user chose to include it.
 */
fun AppSettings.shareChain(c: Chain, profile: VpnProfile? = null): ChainShare {
    var out = c.copy(hops = c.hops.map { if (it.hopKind == HopKind.PROXY) it.copy(proxyId = "") else it })
    if (out.dns.mode == "CUSTOM") {
        out = out.copy(dns = out.dns.copy(servers = out.dns.servers.map { e -> dnsServers.firstOrNull { it.id == e }?.address ?: e }))
    }
    if (out.badIpAction.isEmpty()) out = out.copy(badIpAction = badIpAction)
    val hop = out.hop(HopKind.VPN)?.let { VpnExit.parse(it.vpn) }
    val p = profile?.takeIf { hop is VpnExit.Imported && hop.id == it.id }
    return ChainShare(chain = out, vpnProfile = p)
}

/**
 * Adds a shared chain under a new id (and a free name), with its VPN profile if it came along and isn't here yet.
 * Returns the settings, the new chain's id and the profiles list to save (unchanged when nothing was added).
 */
fun AppSettings.importChain(share: ChainShare, profiles: List<VpnProfile>): Triple<AppSettings, String, List<VpnProfile>> {
    var c = share.chain.copy(id = chainId())
    var name = c.name.ifEmpty { "Shared chain" }
    if (chains.any { it.name == name }) {
        var n = 2
        while (chains.any { it.name == "$name $n" }) n++
        name = "$name $n"
    }
    c = c.copy(name = name)
    var list = profiles
    val p = share.vpnProfile
    // Only a hop that names an imported profile takes the link's profile: a Mullvad hop stays Mullvad (G2), else the
    // saved chain would tunnel through the link author's server while the preview said "Mullvad".
    val i = c.hops.indexOfFirst { it.hopKind == HopKind.VPN && VpnExit.parse(it.vpn) is VpnExit.Imported }
    if (p != null && i >= 0) {
        val same = list.firstOrNull { it.config.trim() == p.config.trim() }
        val id = same?.id ?: VpnProfile(name = p.name, config = p.config).also { list = list + it }.id
        c = c.copy(hops = c.hops.toMutableList().also { it[i] = it[i].copy(vpn = VpnExit.imported(id)) })
    }
    // DNS addresses that match a saved server become that server again.
    c = c.copy(dns = c.dns.copy(servers = c.dns.servers.map { a -> dnsServers.firstOrNull { it.address == a }?.id ?: a }),
        hops = Chain.valid(c.hops))
    return Triple(copy(chains = chains + c), c.id, list)
}
