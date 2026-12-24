package dev.resproxy.data

import kotlinx.serialization.Serializable
import java.util.UUID

/** What a provider sells: rotating residential pools, static ISP IPs, dedicated mobile modems. */
@Serializable
enum class ProxyType(val label: String) {
    RESIDENTIAL("Residential"),
    ISP("ISP (static)"),
    MOBILE("Mobile"),
}

/**
 * [types]: the proxy types the app supports for this provider (first = default). [rotating] residential pools take
 * targeting and session parameters; ISP and mobile proxies are a list of fixed endpoints ([StaticProxy]).
 */
@Serializable
enum class Provider(val label: String, val types: List<ProxyType>) {
    IPROYAL("IPRoyal", listOf(ProxyType.RESIDENTIAL, ProxyType.ISP, ProxyType.MOBILE)),
    GEONODE("Geonode", listOf(ProxyType.RESIDENTIAL, ProxyType.ISP)),
    MOBILEPROXY("mobileproxy.space", listOf(ProxyType.MOBILE)),
    GENERIC("Custom", listOf(ProxyType.RESIDENTIAL)),
    ;

    companion object {
        /** Providers offered in the UI, in display order. */
        val shown = listOf(IPROYAL, GEONODE, MOBILEPROXY)
    }
}

@Serializable
enum class Protocol(val label: String) { SOCKS5("SOCKS5"), HTTP("HTTP") }

@Serializable
enum class TunnelMode { FULL, PROXY_ONLY }

@Serializable
enum class SplitMode { ALL, ONLY_SELECTED, EXCEPT_SELECTED }

/**
 * One fixed proxy endpoint: a static ISP IP or a dedicated mobile modem. Credentials are used verbatim.
 * [httpPort] / [socksPort] 0 = that protocol isn't offered. [rotateUrl]: a mobile proxy's change-IP link.
 * [expiresAt]: epoch ms the provider stops serving it (0 = unknown). [remoteId]: the provider's id when it came from
 * its API (a refresh updates these entries and keeps the ones added by hand).
 */
@Serializable
data class StaticProxy(
    val id: String = UUID.randomUUID().toString().take(8),
    val type: ProxyType = ProxyType.ISP,
    val name: String = "",
    val host: String = "",
    val httpPort: Int = 0,
    val socksPort: Int = 0,
    val username: String = "",
    val password: String = "",
    val country: String = "",
    val rotateUrl: String = "",
    val expiresAt: Long = 0,
    val remoteId: String = "",
) {
    val label: String get() = name.ifBlank { host }
}

/**
 * Provider login. [username] / [password] are the residential proxy login. The API fields fetch location lists,
 * balances and the proxy list: IPRoyal's residential API takes [apiToken], its main API (ISP / mobile orders,
 * dashboard → Settings → API) [apiToken2]; Geonode the dashboard login ([apiLogin] / [apiPassword]);
 * mobileproxy.space its API token ([apiToken]). [proxies]: ISP and mobile proxies.
 */
@Serializable
data class Account(
    val provider: Provider = Provider.IPROYAL,
    val username: String = "",
    val password: String = "",
    val apiToken: String = "",
    val apiLogin: String = "",
    val apiPassword: String = "",
    val apiToken2: String = "",
    val proxies: List<StaticProxy> = emptyList(),
) {
    fun proxies(type: ProxyType) = proxies.filter { it.type == type }

    /** Whether this account can connect with [type]. */
    fun ready(type: ProxyType) = if (type == ProxyType.RESIDENTIAL) username.isNotBlank() else proxies(type).isNotEmpty()
}

/** Target location as provider codes; names are kept for display. Empty code = any. */
@Serializable
data class Location(
    val country: String = "",
    val countryName: String = "",
    val state: String = "",
    val stateName: String = "",
    val city: String = "",
    val cityName: String = "",
) {
    val label: String
        get() = listOf(cityName, stateName, countryName).filter { it.isNotBlank() }.joinToString(", ").ifEmpty { "Any location" }
}

@Serializable
data class Gateway(val host: String = "", val port: Int = 0)

const val MAX_LIFETIME_MINUTES = 7 * 1440

/** Technical options, all in Settings → Advanced. */
@Serializable
data class ConnectionSettings(
    val protocol: Protocol = Protocol.SOCKS5,
    val sticky: Boolean = true,
    /** Max allowed: IPRoyal 7 days; Geonode is capped to 24 h by its preset. */
    val lifetimeMinutes: Int = MAX_LIFETIME_MINUTES,
    /** Per-provider gateway override; empty host / 0 port = preset default. */
    val gateways: Map<Provider, Gateway> = emptyMap(),
    val tunnelMode: TunnelMode = TunnelMode.FULL,
    val splitMode: SplitMode = SplitMode.ALL,
    val apps: Set<String> = emptySet(),
    /** Chrome extension's split tunnelling by site (domains). Unused on Android; kept so backups round-trip. */
    val siteSplitMode: SplitMode = SplitMode.ALL,
    val sites: Set<String> = emptySet(),
)

/**
 * Everything the tunnel needs, derived from [Account] + [AppSettings] at connect time.
 * [host] / [port] left empty / 0 fall back to the provider preset defaults.
 */
@Serializable
data class Profile(
    val id: String = UUID.randomUUID().toString(),
    val name: String = "New profile",
    val provider: Provider = Provider.IPROYAL,
    val protocol: Protocol = Protocol.SOCKS5,
    val host: String = "",
    val port: Int = 0,
    val username: String = "",
    val password: String = "",
    val country: String = "",
    val state: String = "",
    val city: String = "",
    val sticky: Boolean = true,
    val lifetimeMinutes: Int = 30,
    val sessionId: String = "",
    val tunnelMode: TunnelMode = TunnelMode.FULL,
    val splitMode: SplitMode = SplitMode.ALL,
    val apps: Set<String> = emptySet(),
    val proxyType: ProxyType = ProxyType.RESIDENTIAL,
    /** Set for ISP / mobile: the endpoint is used verbatim, no targeting or sessions. */
    val static: StaticProxy? = null,
    /** False for a chain that doesn't end in a proxy (exit node / VPN / direct): the fields above are unused. */
    val proxy: Boolean = true,
) {
    /** A static IP or a modem: no sticky sessions to switch. */
    val isStatic: Boolean get() = static != null

    companion object {
        /** The active chain without a proxy hop: only the routing settings matter. */
        fun chainOnly(c: Chain, s: AppSettings) = Profile(
            id = "chain:${c.id}", name = c.name.ifEmpty { "My chain" }, sticky = false, proxy = false,
            tunnelMode = s.connection.tunnelMode, splitMode = s.connection.splitMode, apps = s.connection.apps,
        )

        fun from(account: Account, s: AppSettings, sessionId: String): Profile {
            val st = if (s.proxyType == ProxyType.RESIDENTIAL) null else s.selectedProxy(account)
            val base = residential(account, s, sessionId)
            return if (st == null) base else base.copy(
                id = "${account.provider.name}:${st.id}", name = "${account.provider.label} · ${st.label}",
                host = st.host, port = 0, username = st.username, password = st.password,
                country = "", state = "", city = "", sticky = false, sessionId = "",
                proxyType = s.proxyType, static = st,
            )
        }

        private fun residential(account: Account, s: AppSettings, sessionId: String) = Profile(
            id = account.provider.name,
            name = account.provider.label,
            provider = account.provider,
            protocol = s.connection.protocol,
            host = s.connection.gateways[account.provider]?.host.orEmpty(),
            port = s.connection.gateways[account.provider]?.port ?: 0,
            username = account.username,
            password = account.password,
            country = s.location.country,
            state = s.location.state,
            city = s.location.city,
            sticky = s.connection.sticky,
            lifetimeMinutes = s.connection.lifetimeMinutes,
            sessionId = sessionId,
            tunnelMode = s.connection.tunnelMode,
            splitMode = s.connection.splitMode,
            apps = s.connection.apps,
        )
    }
}

@Serializable
enum class Verdict(val severity: Int) { UNKNOWN(-1), CLEAN(0), SUSPICIOUS(1), BAD(2) }

@Serializable
data class ApiKeys(
    val abuseIpDb: String = "",
    val ipqs: String = "",
    val proxycheck: String = "",
    val ipapiIs: String = "",
    val scamalyticsUser: String = "",
    val scamalyticsKey: String = "",
    /** The account's API host from the Scamalytics dashboard (`apiNN.scamalytics.com`); see [scamalyticsApiHost]. */
    val scamalyticsHost: String = "",
)

/** Scamalytics API host from what the user typed (host or the dashboard's whole URL); only `*.scamalytics.com`. */
fun scamalyticsApiHost(raw: String): String {
    val h = raw.trim().lowercase().substringAfter("://").substringBefore('/').substringBefore('?').substringBefore(':')
    return if (Regex("^[a-z0-9-]+\\.scamalytics\\.com$").matches(h)) h else "api12.scamalytics.com"
}

@Serializable
data class AppSettings(
    val schema: Int = 0,
    val provider: Provider = Provider.IPROYAL,
    val location: Location = Location(),
    val sessionId: String = "",
    val connection: ConnectionSettings = ConnectionSettings(),
    /** Keep the TUN up (traffic blocked) while connecting or when the proxy fails. */
    val killSwitch: Boolean = true,
    /** Reconnect on app start / boot if the user didn't disconnect. */
    val autoConnect: Boolean = true,
    val wasConnected: Boolean = false,
    val recheckOnConnect: Boolean = true,
    val autoRotate: Boolean = true,
    val rotateThreshold: Verdict = Verdict.SUSPICIOUS,
    val maxRotations: Int = 10,
    val healthIntervalSec: Int = 30,
    /** Last location used with each provider, restored when switching back. */
    val savedLocations: Map<Provider, Location> = emptyMap(),
    /** Route the upstream proxy connection through the VPN selected in [vpnExit]. */
    val chainEnabled: Boolean = false,
    /** Which VPN to chain through: `wg:<VpnProfile.id>` or `mullvad:<country | country-city | relay hostname>`. */
    val vpnExit: String = "",
    /** Keep local-network traffic (printers, Chromecast, router UI) off the VPN. */
    val bypassLan: Boolean = true,
    /**
     * Sticky session last used for each provider + location ([sessionKey]), so switching back keeps the same
     * exit IP until the session's lifetime runs out. "New IP" replaces the entry.
     */
    val sessions: Map<String, SavedSession> = emptyMap(),
    /** This phone as a device in the user's tailnet (Android only; Chrome and iOS keep it for round trips). */
    val tailnet: TailnetSettings = TailnetSettings(),
    /** Which of the provider's products is used. ISP / mobile pick one of the account's [StaticProxy]s ([proxyId]). */
    val proxyType: ProxyType = ProxyType.RESIDENTIAL,
    val proxyId: String = "",
    /**
     * Proxy types whose IP is never changed by the app on its own (no auto-rotate, no switch when the exit stops
     * answering); "New IP" asks twice. Default: ISP, a paid static IP.
     */
    val keepIp: Set<ProxyType> = setOf(ProxyType.ISP),
    /** Notify when a provider's balance runs low: traffic below [lowTrafficMb] or time below [lowDays]. */
    val balanceAlerts: Boolean = true,
    val lowTrafficMb: Int = 1024,
    val lowDays: Int = 5,
    /** Saved chains (never empty after [normalizeChains]), the one in use, site rules. See Chains.kt. */
    val chains: List<Chain> = emptyList(),
    val activeChain: String = "",
    val rules: List<Rule> = emptyList(),
    /** `BLOCK` or `WARN`: what a proxy exit's bad verdict does. Exits without a proxy only warn. */
    val badIpAction: String = "BLOCK",
    /** Saved DNS servers (DoH, DoT, plain) that [dns] and chains pick from. */
    val dnsServers: List<DnsServer> = emptyList(),
    /** DNS of chains set to `DEFAULT`: `AUTO` or `CUSTOM`. */
    val dns: ChainDns = ChainDns(mode = "AUTO"),
) {
    /** The selected ISP / mobile proxy of [account] (the first of the type when [proxyId] is gone), or null. */
    fun selectedProxy(account: Account?): StaticProxy? {
        val list = account?.proxies(proxyType).orEmpty()
        return list.firstOrNull { it.id == proxyId } ?: list.firstOrNull()
    }

    /** The current IP must not be changed by the app on its own. */
    val ipLocked: Boolean get() = proxyType in keepIp

    /** Lifetime the provider actually applies (Geonode caps sticky sessions at 24 h). */
    val effectiveLifetime: Int get() = connection.lifetimeMinutes.coerceIn(1, if (provider == Provider.GEONODE) 1440 else MAX_LIFETIME_MINUTES)

    val sessionKey: String get() = listOf(provider.name, location.country, location.state, location.city).joinToString("|")

    /** Sets [sessionId] and remembers it for the current provider + location. */
    fun withSession(id: String, now: Long = System.currentTimeMillis()): AppSettings {
        val same = sessions[sessionKey]?.takeIf { it.id == id && !it.expired(now) }
        val kept = sessions.filterValues { !it.expired(now) } - sessionKey
        val entry = same ?: SavedSession(id, now, effectiveLifetime)
        return copy(sessionId = id, sessions = if (id.isEmpty()) kept else kept + (sessionKey to entry))
    }

    /** Picks up the remembered session for the current provider + location, or none (a new one gets made). */
    fun restoreSession(now: Long = System.currentTimeMillis()): AppSettings =
        copy(sessionId = sessions[sessionKey]?.takeIf { !it.expired(now) }?.id.orEmpty())

    /**
     * Sessions for other places than the active one (site-rule chains): [places] is session key → lifetime. A place's
     * live session is kept, a missing or expired one is made with [newId]; the active [sessionId] and every other
     * entry stay as they are. Returns the settings to save (this very object when nothing was missing) and each
     * place's session id.
     */
    fun withPlaceSessions(places: Map<String, Int>, now: Long = System.currentTimeMillis(), newId: () -> String): Pair<AppSettings, Map<String, String>> {
        var map = sessions
        val ids = mutableMapOf<String, String>()
        for ((key, lifetime) in places) {
            val have = map[key]?.takeIf { !it.expired(now) }
            val e = have ?: SavedSession(newId(), now, lifetime).also { map = map + (key to it) }
            ids[key] = e.id
        }
        return (if (map === sessions) this else copy(sessions = map)) to ids
    }

    companion object {
        const val SCHEMA = 5
    }
}

/**
 * Joining a tailnet. The auth key and the node's key are secrets kept per install ([TailnetRepository]), never in
 * settings or backups.
 */
@Serializable
data class TailnetSettings(
    val enabled: Boolean = false,
    /** Device name in the tailnet; empty = `resproxy-<phone model>`. */
    val hostname: String = "",
    /** Coordination server; empty = Tailscale. Set for Headscale. */
    val controlUrl: String = "",
    /** Inbound: peers reach services on the phone that listen on all interfaces, on any port. */
    val acceptInbound: Boolean = true,
    /** Inbound: these ports also reach services that listen on 127.0.0.1 only (explicit opt-in). */
    val loopbackPorts: Set<Int> = emptySet(),
    /** Use subnet routes other devices advertise (e.g. a home LAN behind a subnet router). */
    val acceptRoutes: Boolean = true,
    /** Control RPC on the tailnet (Android only, `vpn/ControlRpc.kt`): off by default; also needs a paired controller. */
    val controlRpc: Boolean = false,
)

@Serializable
data class SavedSession(val id: String, val createdAt: Long, val lifetimeMinutes: Int) {
    /** A minute of margin so we never reuse a session the provider is about to drop. */
    fun expired(now: Long) = now >= createdAt + (lifetimeMinutes - 1) * 60_000L
}

/** Legacy single imported WireGuard config (backups made before VPN profiles). */
@Serializable
data class VpnChain(val name: String = "", val config: String = "")

/** An imported WireGuard `.conf`; stored encrypted (it contains the private key). */
@Serializable
data class VpnProfile(
    val id: String = UUID.randomUUID().toString().take(8),
    val name: String = "",
    val config: String = "",
)

/** This install's WireGuard key registered on the Mullvad account (per install, never synced). */
@Serializable
data class MullvadDevice(
    val id: String = "",
    val name: String = "",
    val privateKey: String = "",
    val publicKey: String = "",
    val ipv4: String = "",
    val ipv6: String = "",
)

/**
 * [signedOut]: the user signed out on this install, or its device was removed from the account (on mullvad.net or by
 * another install). Then nothing signs in again by itself (that would take a device slot): the user taps Log in.
 */
@Serializable
data class MullvadAccount(
    val number: String = "",
    val expiry: String = "",
    val device: MullvadDevice? = null,
    val signedOut: Boolean = false,
)

/** Parsed [AppSettings.vpnExit]. */
sealed interface VpnExit {
    data class Imported(val id: String) : VpnExit
    /** [code]: `se`, `se-got` or a relay hostname like `se-got-wg-001`. */
    data class Mullvad(val code: String) : VpnExit

    companion object {
        fun parse(s: String): VpnExit? = when {
            s.startsWith("wg:") -> Imported(s.removePrefix("wg:"))
            s.startsWith("mullvad:") -> Mullvad(s.removePrefix("mullvad:"))
            else -> null
        }
        fun imported(id: String) = "wg:$id"
        fun mullvad(code: String) = "mullvad:$code"
    }
}

/** Cumulative bytes per provider, for providers that bill per GB. */
@Serializable
data class UsageTotals(val rxBytes: Long = 0, val txBytes: Long = 0)
