package dev.resproxy.provider

import dev.resproxy.data.Account
import dev.resproxy.data.AppSettings
import dev.resproxy.data.Provider
import dev.resproxy.data.ProxyType
import dev.resproxy.data.StaticProxy
import dev.resproxy.net.Resolver
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import okhttp3.Credentials
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.io.IOException
import java.time.LocalDateTime
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.concurrent.TimeUnit
import kotlin.math.roundToLong

/**
 * What a provider says is left. Null fields = not known (no API access, or the provider doesn't report it).
 * [ispExpiry] / [mobileExpiry]: soonest expiry of the provider's ISP / mobile orders, for proxies the order list
 * doesn't name. [money]: account balance in [currency].
 */
@Serializable
data class Balance(
    val provider: Provider,
    val trafficLeftBytes: Long? = null,
    /** Traffic bought, where the provider says (Geonode): the 5% alert needs it. */
    val trafficTotalBytes: Long? = null,
    val money: Double? = null,
    val currency: String = "",
    val ispExpiry: Long? = null,
    val mobileExpiry: Long? = null,
    val fetchedAt: Long = 0,
    val error: String? = null,
)

/**
 * After a fetch where some part failed ([Balance.error]): figures that part would have set are taken from [prev], so
 * a failed check neither blanks the display nor re-arms an alert.
 */
fun Balance.keepingFrom(prev: Balance?): Balance = if (error == null || prev == null) this else copy(
    trafficLeftBytes = trafficLeftBytes ?: prev.trafficLeftBytes,
    trafficTotalBytes = trafficTotalBytes ?: prev.trafficTotalBytes,
    money = money ?: prev.money,
    currency = currency.ifEmpty { prev.currency },
    ispExpiry = ispExpiry ?: prev.ispExpiry,
    mobileExpiry = mobileExpiry ?: prev.mobileExpiry,
)

/** An IPRoyal ISP / mobile order: when it ends and which proxy hosts it covers. */
data class ProviderOrder(val id: String, val type: ProxyType, val expiresAt: Long, val hosts: List<String>, val location: String)

data class Alert(val key: String, val title: String, val text: String)

/** Pasting proxy lists, parsing provider API answers, balances and low-balance alerts. See shared/FORMAT.md. */
object Providers {
    const val GB = 1_000_000_000L
    /** Alert when less than this share of the traffic bought is left. */
    const val LOW_TRAFFIC_PERCENT = 5
    private const val DAY_MS = 24 * 60 * 60 * 1000L

    /** Whether [a] has what's needed to ask the provider for a balance. */
    fun canFetchBalance(a: Account?): Boolean = when (a?.provider) {
        null -> false
        Provider.IPROYAL -> a.apiToken.isNotBlank() || a.apiToken2.isNotBlank()
        Provider.GEONODE -> ProviderLocations.geonodeAuth(a) != null
        Provider.MOBILEPROXY -> a.apiToken.isNotBlank()
        Provider.GENERIC -> false
    }

    // region pasted lists

    // A host: a bracketed IPv6 literal or a name / IPv4 address. Passwords may contain `@` (the last one splits).
    private const val HOST = """(\[[0-9A-Fa-f:.]+\]|[^:\s/@\[\]]+)"""
    private val urlLine = Regex("""^(socks5h?|socks|https?)://([^:@\s]*):(\S*)@$HOST:(\d+)/?$""", RegexOption.IGNORE_CASE)
    private val atLine = Regex("""^([^:@\s]+):(\S+)@$HOST:(\d+)$""")
    private val colonLine = Regex("""^$HOST:(\d+):([^\s:]+):(\S+)$""")
    private val userFirstLine = Regex("""^([^\s:@/]+):([^\s:]+):$HOST:(\d+)$""")

    /** One proxy per line (see FORMAT.md); lines that aren't proxies are skipped, duplicates merged. */
    fun parseProxyList(text: String, provider: Provider, type: ProxyType): List<StaticProxy> {
        val out = LinkedHashMap<String, StaticProxy>()
        for (raw in text.lines()) {
            val line = csvToLine(raw.trim())
            if (line.isEmpty() || line.startsWith("#")) continue
            val parts = line.split(Regex("\\s+"))
            val rotate = parts.drop(1).firstOrNull { it.startsWith("http://", true) || it.startsWith("https://", true) }.orEmpty()
            val p = parseLine(parts[0], provider, type)?.copy(rotateUrl = rotate) ?: continue
            val key = listOf(p.host, p.httpPort, p.socksPort, p.username).joinToString("|")
            if (key !in out) out[key] = p
        }
        return out.values.toList()
    }

    /**
     * A CSV row from a dashboard export (`host,port,user,pass[,link]`, `,` `;` or tab, quotes stripped) as a
     * `host:port:user:pass [link]` line; any other line is returned as it is (a header row then isn't a proxy).
     */
    internal fun csvToLine(line: String): String {
        if (line.none { it == ',' || it == ';' || it == '\t' }) return line
        val f = line.split(',', ';', '\t').map { it.trim().removeSurrounding("\"").trim() }
        if (f.size < 4 || f[1].isEmpty() || !f[1].all(Char::isDigit)) return line
        return "${f[0]}:${f[1]}:${f[2]}:${f[3]}" + f.drop(4).firstOrNull { it.startsWith("http", true) }?.let { " $it" }.orEmpty()
    }

    private fun parseLine(t: String, provider: Provider, type: ProxyType): StaticProxy? {
        var socks = false
        val (host, port, user, pass) = urlLine.find(t)?.groupValues?.let { g ->
            socks = g[1].lowercase().startsWith("socks")
            listOf(g[4], g[5], decode(g[2]), decode(g[3]))
        } ?: atLine.find(t)?.groupValues?.let { g -> listOf(g[3], g[4], g[1], g[2]) }
            ?: colonLine.find(t)?.groupValues?.takeUnless { g -> looksUserFirst(g[1], g[3], g[4]) }?.let { g -> listOf(g[1], g[2], g[3], g[4]) }
            ?: userFirstLine.find(t)?.groupValues?.takeIf { g -> looksLikeHost(g[3]) }?.let { g -> listOf(g[3], g[4], g[1], g[2]) }
            ?: return null
        val n = port.toIntOrNull()?.takeIf { it in 1..65535 } ?: return null
        var http = if (socks) 0 else n
        var socksPort = if (socks) n else 0
        // IPRoyal ISP: HTTP 12323 and SOCKS5 12324 on every IP.
        if (provider == Provider.IPROYAL && type == ProxyType.ISP) {
            if (n == 12323 || n == 12324) { http = 12323; socksPort = 12324 }
        }
        return StaticProxy(type = type, host = host.removeSurrounding("[", "]"), httpPort = http, socksPort = socksPort, username = user, password = pass)
    }

    private fun looksLikeHost(s: String) = s.startsWith("[") || '.' in s || dev.resproxy.net.IpLiteral.isLiteral(s)

    /** `alice:12345:1.2.3.4:8080` is `user:pass:host:port`: the first field isn't a host, the third is, the fourth is a port. */
    private fun looksUserFirst(first: String, third: String, fourth: String) =
        !looksLikeHost(first) && looksLikeHost(third) && fourth.toIntOrNull()?.let { it in 1..65535 } == true

    /** Percent-decoding of a URL's user / password (`+` stays `+`); text that isn't valid percent-encoding is kept. */
    internal fun decode(s: String): String {
        if ('%' !in s) return s
        val out = java.io.ByteArrayOutputStream()
        var i = 0
        while (i < s.length) {
            val c = s[i]
            if (c == '%') {
                if (i + 2 >= s.length) return s
                val hex = s.substring(i + 1, i + 3)
                if (!hex.all { it in '0'..'9' || it.lowercaseChar() in 'a'..'f' }) return s
                val h = hex.toInt(16)
                out.write(h); i += 3
            } else {
                out.write(c.toString().toByteArray()); i++
            }
        }
        val b = out.toByteArray()
        val d = java.nio.charset.StandardCharsets.UTF_8.newDecoder()
        return runCatching { d.decode(java.nio.ByteBuffer.wrap(b)).toString() }.getOrDefault(s)
    }

    /** Replaces the [type] proxies that came from the provider's API with [fresh]; hand-added ones are kept. */
    fun mergeRemote(current: List<StaticProxy>, type: ProxyType, fresh: List<StaticProxy>): List<StaticProxy> {
        val byRemote = current.filter { it.type == type && it.remoteId.isNotEmpty() }.associateBy { it.remoteId }
        val kept = current.filter { it.type != type || it.remoteId.isEmpty() }
        // Keep the local id so the selection survives a refresh.
        return kept + fresh.map { f -> byRemote[f.remoteId]?.let { f.copy(id = it.id) } ?: f }
    }

    /**
     * What the API changed between [before] and [after] (the list a fetch started from and its result), applied to
     * [current], the list as it is now: proxies the user added, edited or removed while the fetch ran stay so (F13).
     */
    fun applyFetched(current: List<StaticProxy>, before: List<StaticProxy>, after: List<StaticProxy>): List<StaticProxy> {
        val old = before.associateBy { it.id }
        val new = after.associateBy { it.id }
        val kept = current.mapNotNull { p ->
            val n = new[p.id]
            when {
                p.id !in old -> p
                n == null -> null // gone at the provider
                p.remoteId.isNotEmpty() && p == old[p.id] -> n
                else -> p.copy(expiresAt = n.expiresAt) // edited meanwhile, or pasted: the API only knows its expiry
            }
        }
        val ids = current.map { it.id }.toSet()
        val remote = current.filter { it.remoteId.isNotEmpty() }.map { it.type to it.remoteId }.toSet()
        return kept + after.filter { it.id !in old && it.id !in ids && (it.type to it.remoteId) !in remote }
    }

    // endregion

    // region API answers

    private val json = Json { ignoreUnknownKeys = true; isLenient = true }

    private fun JsonElement?.str(): String = (this as? JsonPrimitive)?.takeIf { it !is JsonNull }?.contentOrNull.orEmpty()
    private fun JsonElement?.num(): Double? = str().trim().toDoubleOrNull()
    private fun JsonElement?.int(): Int = num()?.toInt() ?: 0
    private fun JsonElement?.obj(): JsonObject? = this as? JsonObject
    private operator fun JsonElement?.get(k: String): JsonElement? = (this as? JsonObject)?.get(k)

    private val dateFmt = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss")
    private fun date(s: String, offsetHours: Int): Long =
        runCatching { LocalDateTime.parse(s.trim(), dateFmt).toInstant(ZoneOffset.ofHours(offsetHours)).toEpochMilli() }.getOrDefault(0)

    /** IPRoyal residential `GET /v1/me`: `available_traffic` in GB. */
    fun parseIpRoyalMe(body: String): Long {
        val gb = json.parseToJsonElement(body)["available_traffic"].num() ?: throw IOException("IPRoyal didn't report the traffic left")
        return (gb * GB).roundToLong()
    }

    /** IPRoyal reseller `GET /orders`. */
    fun parseIpRoyalOrders(body: String): List<ProviderOrder> {
        val data = json.parseToJsonElement(body)["data"] as? JsonArray ?: return emptyList()
        return data.mapNotNull { o ->
            o.obj() ?: return@mapNotNull null
            val product = o["product_name"].str().lowercase()
            val type = if ("mobile" in product || "4g" in product) ProxyType.MOBILE else ProxyType.ISP
            val hosts = (o["proxy_data"]["proxies"] as? JsonArray).orEmpty().mapNotNull { p ->
                when (p) {
                    is JsonPrimitive -> p.str().substringBefore(':').trim()
                    is JsonObject -> (p["ip"].str().ifEmpty { p["host"].str() }).trim()
                    else -> null
                }?.takeIf { it.isNotEmpty() }
            }
            ProviderOrder(o["id"].str(), type, date(o["expire_date"].str(), 0), hosts, o["location"].str())
        }
    }

    /** Sets [proxies]' expiry from the IPRoyal orders that name their host. */
    fun applyOrders(proxies: List<StaticProxy>, orders: List<ProviderOrder>): List<StaticProxy> = proxies.map { p ->
        val o = orders.filter { it.type == p.type && p.host.trim() in it.hosts && it.expiresAt > 0 }.maxByOrNull { it.expiresAt }
        if (o != null) p.copy(expiresAt = o.expiresAt) else p
    }

    private fun mobileproxyCheck(e: JsonElement) {
        if (e["status"].str().equals("err", true)) throw IOException(e["message"].str().ifEmpty { "mobileproxy.space returned an error" })
    }

    /** mobileproxy.space `get_my_proxy`: a JSON array (numbers may be strings), or an error object. */
    fun parseMobileproxyList(body: String): List<StaticProxy> {
        val e = json.parseToJsonElement(body)
        mobileproxyCheck(e)
        val arr = e as? JsonArray ?: throw IOException("Unexpected answer from mobileproxy.space")
        return arr.mapNotNull { p ->
            p.obj() ?: return@mapNotNull null
            val id = p["proxy_id"].str().removeSuffix(".0")
            val name = p["proxy_comment"].str().trim().ifEmpty {
                listOf(p["proxy_geo"].str(), p["proxy_operator"].str()).filter { it.isNotBlank() }.joinToString(" · ")
            }
            StaticProxy(
                id = "mps$id", type = ProxyType.MOBILE, name = name,
                host = p["proxy_hostname"].str().ifBlank { p["proxy_host_ip"].str() }.trim(),
                httpPort = p["proxy_http_port"].int(), socksPort = p["proxy_socks5_port"].int(),
                username = p["proxy_login"].str(), password = p["proxy_pass"].str(),
                rotateUrl = p["proxy_change_ip_url"].str(), expiresAt = date(p["proxy_exp"].str(), 3), remoteId = id,
            )
        }
    }

    /** mobileproxy.space `get_balance`. */
    fun parseMobileproxyBalance(body: String): Double {
        val e = json.parseToJsonElement(body)
        mobileproxyCheck(e)
        return e["balance"].num() ?: throw IOException("mobileproxy.space didn't report the balance")
    }

    /**
     * Geonode `monitor-light/proxies`: traffic left and bought, in bytes. Left = bought (`totalBandwidthInGB`,
     * GB = 1e9) minus used (`default`, bytes), both under `data.bandwidth.data`.
     */
    fun parseGeonodeTraffic(body: String): Pair<Long, Long> {
        val d = json.parseToJsonElement(body)["data"]["bandwidth"]["data"]
        val used = d["default"].num()
        val totalGb = d["totalBandwidthInGB"].num()
        if (used == null || totalGb == null) throw IOException("Geonode didn't report the traffic left")
        return (totalGb * GB - used).toLong().coerceAtLeast(0) to (totalGb * GB).toLong()
    }

    // endregion

    // region fetching

    private val http = OkHttpClient.Builder().dns(Resolver).callTimeout(30, TimeUnit.SECONDS).build()

    private fun get(url: String, headers: Map<String, String>, who: String): String {
        val req = Request.Builder().url(url).header("Accept", "application/json").apply { headers.forEach { (k, v) -> header(k, v) } }.build()
        return http.newCall(req).execute().use { r ->
            if (r.code == 401 || r.code == 403) throw IOException("$who rejected the API token")
            if (r.code == 429) throw IOException("$who: too many requests, try again in a minute")
            if (!r.isSuccessful) throw IOException("$who API error ${r.code}")
            r.body?.string().orEmpty()
        }
    }

    const val MPS_API = "https://mpsapi.com/api.html"
    /**
     * Whether [url] is IPRoyal's own rotation API, the only place the API token is sent (G1): https, host exactly
     * `apid.iproyal.com`, path under `/v1/reseller/orders/4g/rotate-ip/`. A substring check sent the token to
     * `https://evil.tld/?x=apid.iproyal.com/v1/…`.
     */
    fun isIproyalRotateUrl(url: String): Boolean {
        val u = runCatching { java.net.URI(url.trim()) }.getOrNull() ?: return false
        return u.scheme.equals("https", true) && u.rawUserInfo == null && u.host.equals("apid.iproyal.com", true) &&
            (u.port == -1 || u.port == 443) && u.rawPath.orEmpty().startsWith("/v1/reseller/orders/4g/rotate-ip/")
    }

    fun fetchMobileproxyList(token: String): List<StaticProxy> =
        parseMobileproxyList(get("$MPS_API?command=get_my_proxy", mapOf("Authorization" to "Bearer ${token.trim()}"), "mobileproxy.space"))

    /** IPRoyal's ISP orders (product 9 = ISP; the API requires product_id and page although its docs say optional). */
    const val IPROYAL_ORDERS_URL = "https://apid.iproyal.com/v1/reseller/orders?product_id=9&page=1&per_page=100&status=confirmed"

    fun fetchIpRoyalOrders(token2: String): List<ProviderOrder> =
        parseIpRoyalOrders(get(IPROYAL_ORDERS_URL, mapOf("X-Access-Token" to token2.trim()), "IPRoyal"))

    /**
     * Asks the provider what's left. Blocking (call on IO). Returns the balance and, when the provider's API lists the
     * proxies or their expiry, the account with its proxies updated. Errors go into [Balance.error] (partial results kept).
     */
    fun fetch(a: Account, now: Long = System.currentTimeMillis()): Pair<Balance, Account> {
        var b = Balance(a.provider, fetchedAt = now)
        var acc = a
        val errors = mutableListOf<String>()
        fun attempt(block: () -> Unit) = try { block() } catch (e: Exception) { errors += (e.message ?: e.javaClass.simpleName) }
        when (a.provider) {
            Provider.IPROYAL -> {
                if (a.apiToken.isNotBlank()) attempt {
                    b = b.copy(trafficLeftBytes = parseIpRoyalMe(get("https://resi-api.iproyal.com/v1/me", mapOf("Authorization" to "Bearer ${a.apiToken.trim()}"), "IPRoyal")))
                }
                if (a.apiToken2.isNotBlank()) attempt {
                    val orders = fetchIpRoyalOrders(a.apiToken2)
                    fun soonest(t: ProxyType) = orders.filter { it.type == t && it.expiresAt > 0 }.minOfOrNull { it.expiresAt }
                    b = b.copy(ispExpiry = soonest(ProxyType.ISP), mobileExpiry = soonest(ProxyType.MOBILE))
                    acc = acc.copy(proxies = applyOrders(acc.proxies, orders))
                }
            }
            Provider.GEONODE -> ProviderLocations.geonodeAuth(a)?.let { (u, p) ->
                attempt {
                    val (left, total) = parseGeonodeTraffic(get("https://monitor.geonode.com/monitor-light/proxies", mapOf("Authorization" to Credentials.basic(u, p)), "Geonode"))
                    b = b.copy(trafficLeftBytes = left, trafficTotalBytes = total)
                }
            }
            Provider.MOBILEPROXY -> if (a.apiToken.isNotBlank()) {
                val auth = mapOf("Authorization" to "Bearer ${a.apiToken.trim()}")
                attempt { acc = acc.copy(proxies = mergeRemote(acc.proxies, ProxyType.MOBILE, fetchMobileproxyList(a.apiToken))) }
                attempt { b = b.copy(money = parseMobileproxyBalance(get("$MPS_API?command=get_balance", auth, "mobileproxy.space")), currency = "RUB") }
            }
            Provider.GENERIC -> {}
        }
        return b.copy(error = errors.distinct().joinToString("; ").ifEmpty { null }) to acc
    }

    /**
     * Changes a mobile proxy's IP through its change-IP link. Returns the provider's message (new IP when it says).
     * mobileproxy.space answers JSON with `format=json`; other links are just requested.
     */
    fun rotate(url: String, ipRoyalToken: String = ""): String {
        val u = if ("changeip.mobileproxy.space" in url && "format=" !in url) url + (if ('?' in url) "&" else "?") + "format=json" else url
        val b = Request.Builder().url(u).header("User-Agent", "Mozilla/5.0 ResProxy")
        // IPRoyal's API rotation (`/v1/reseller/orders/4g/rotate-ip/{key}`) is a POST with the main API token.
        if (isIproyalRotateUrl(u)) {
            if (ipRoyalToken.isBlank()) throw IOException("IPRoyal's rotation API needs the main API token (Settings → Providers → IPRoyal)")
            b.header("X-Access-Token", ipRoyalToken.trim()).post(ByteArray(0).toRequestBody(null))
        }
        val req = b.build()
        return http.newCall(req).execute().use { r ->
            val body = r.body?.string().orEmpty()
            if (!r.isSuccessful) throw IOException("Change-IP link answered ${r.code}")
            val e = runCatching { json.parseToJsonElement(body) }.getOrNull()
            if (e != null && e["status"].str().equals("err", true)) throw IOException(e["message"].str().ifEmpty { "Change-IP link failed" })
            e?.get("new_ip").str().ifEmpty { e?.get("message").str() }
        }
    }

    // endregion

    // region alerts

    /** When [p] stops working: its own expiry, else the soonest order of its type the provider reported. */
    fun expiryOf(p: StaticProxy, b: Balance?): Long =
        p.expiresAt.takeIf { it > 0 } ?: (if (p.type == ProxyType.MOBILE) b?.mobileExpiry else b?.ispExpiry) ?: 0

    /** What to do when [p]'s expiry isn't known because IPRoyal's Main API token is missing; null otherwise. */
    fun expiryHint(a: Account?, p: StaticProxy, b: Balance?): String? =
        if (a?.provider == Provider.IPROYAL && p.type == ProxyType.ISP && a.apiToken2.isBlank() && expiryOf(p, b) <= 0)
            "Expiry unknown: add the Main API token in Settings → Providers → IPRoyal" else null

    /** Low-balance conditions true right now; the caller notifies the ones it hasn't notified yet. */
    fun dueAlerts(s: AppSettings, accounts: Collection<Account>, balances: Map<Provider, Balance>, now: Long): List<Alert> {
        if (!s.balanceAlerts) return emptyList()
        val out = mutableListOf<Alert>()
        for (a in accounts) {
            val b = balances[a.provider]
            val label = a.provider.label
            b?.trafficLeftBytes?.let { left ->
                // Two limits, each with its own alert: the user's MB and 5% of the traffic bought. Only the lowest one
                // crossed is due, so passing both at once is one notification.
                val low = s.lowTrafficMb.toLong() * 1024 * 1024
                val total = b.trafficTotalBytes ?: 0
                val pct = total / 100 * LOW_TRAFFIC_PERCENT
                val underLow = left < low
                val underPct = left < pct
                if (underPct && !(underLow && low <= pct)) {
                    out += Alert("${a.provider}:traffic5", "$label: less than $LOW_TRAFFIC_PERCENT% traffic left",
                        "${formatBytes(left)} of ${formatBytes(total)} left")
                } else if (underLow) {
                    out += Alert("${a.provider}:traffic", "$label: traffic running low", "${formatBytes(left)} of residential traffic left")
                }
            }
            // Proxies of one order expire together: one alert for them.
            for ((k, group) in a.proxies.groupBy { it.type to expiryOf(it, b) }) {
                val (type, exp) = k
                if (exp <= 0 || exp - now >= s.lowDays * DAY_MS) continue
                val one = group.size == 1
                val what = if (one) "${type.label} proxy ${group[0].label}" else "${group.size} ${type.label} proxies"
                out += Alert("${a.provider}:exp:${group[0].id}", "$label: ${if (one) "proxy" else "proxies"} expiring", when {
                    exp <= now -> "$what ${if (one) "has" else "have"} expired"
                    else -> "$what ${if (one) "expires" else "expire"} in ${formatLeft(exp - now)}"
                })
            }
        }
        return out
    }

    fun formatBytes(b: Long): String = when {
        b >= GB -> String.format(java.util.Locale.US, "%.1f GB", b.toDouble() / GB)
        else -> String.format(java.util.Locale.US, "%.0f MB", b.toDouble() / 1_000_000)
    }

    fun formatLeft(ms: Long): String {
        val h = ms / 3_600_000
        return when {
            ms <= 0 -> "expired"
            h >= 48 -> "${h / 24} days"
            h >= 1 -> "$h h"
            else -> "${ms / 60_000} min"
        }
    }

    // endregion
}
