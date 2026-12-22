package dev.resproxy.reputation

import dev.resproxy.data.ApiKeys
import dev.resproxy.data.SettingsRepository
import dev.resproxy.data.Verdict
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import dev.resproxy.net.Resolver
import okhttp3.ConnectionPool
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.OkHttpClient
import okhttp3.Request
import java.io.IOException
import java.net.InetSocketAddress
import java.net.Proxy
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit

data class ExitIp(val ip: String, val latencyMs: Long)

class ReputationRepository(private val settings: SettingsRepository) {

    /** Reputation APIs are called directly (the app is excluded from its own VPN) to save proxy GB. */
    private val direct = OkHttpClient.Builder()
        .dns(Resolver)
        .connectTimeout(6, TimeUnit.SECONDS)
        .readTimeout(6, TimeUnit.SECONDS)
        .callTimeout(8, TimeUnit.SECONDS)
        .build()

    private val cache = ConcurrentHashMap<String, ReputationReport>()

    /** Client that goes through the local credential-injecting proxy, i.e. through the residential IP. */
    fun proxiedClient(localProxyPort: Int): OkHttpClient = direct.newBuilder()
        .proxy(Proxy(Proxy.Type.HTTP, InetSocketAddress("127.0.0.1", localProxyPort)))
        .apply {
            // The app's own local proxies want a token (D1): CONNECT gets it from the (preemptive) authenticator,
            // plain-http requests through the proxy carry it as a header (never https ones: that would reach the site).
            val token = dev.resproxy.net.LocalProxyAuth.token(localProxyPort)
            if (token != null) {
                proxyAuthenticator { _, resp ->
                    if (resp.request.header("Proxy-Authorization") != null) null // refused with it: don't loop
                    else resp.request.newBuilder().header("Proxy-Authorization", dev.resproxy.net.LocalProxyAuth.header(token)).build()
                }
                addNetworkInterceptor { chain ->
                    val r = chain.request()
                    chain.proceed(if (!r.isHttps) r.newBuilder().header("Proxy-Authorization", dev.resproxy.net.LocalProxyAuth.header(token)).build() else r)
                }
            }
        }
        .connectionPool(ConnectionPool(0, 1, TimeUnit.SECONDS))
        .connectTimeout(15, TimeUnit.SECONDS)
        .readTimeout(15, TimeUnit.SECONDS)
        .callTimeout(20, TimeUnit.SECONDS)
        .build()

    /** The exit IP through the local proxy, or with [localProxyPort] null this phone's own (the app is outside its VPN). */
    suspend fun exitIp(localProxyPort: Int?): ExitIp = withContext(Dispatchers.IO) {
        val client = localProxyPort?.let(::proxiedClient) ?: direct
        var last: Exception? = null
        for (url in IP_ECHO) {
            try {
                val start = System.nanoTime()
                val body = client.newCall(Request.Builder().url(url).build()).execute().use { r ->
                    if (!r.isSuccessful) throw IOException("${r.code} ${r.message}")
                    r.body?.string().orEmpty()
                }
                val ms = (System.nanoTime() - start) / 1_000_000
                val raw = if (body.trimStart().startsWith("{")) {
                    Json.parseToJsonElement(body).jsonObject["ip"]!!.jsonPrimitive.content
                } else body
                val ip = parseEcho(raw) ?: throw IOException("IP echo didn't answer an IP address")
                return@withContext ExitIp(ip, ms)
            } catch (e: Exception) {
                last = e
            }
        }
        throw IOException("Could not determine exit IP: ${last?.message}", last)
    }

    /** Health probe through the proxy. Returns latency in ms, or null on failure. */
    suspend fun probe(localProxyPort: Int): Long? = withContext(Dispatchers.IO) {
        runCatching {
            val start = System.nanoTime()
            proxiedClient(localProxyPort).newCall(Request.Builder().url(PROBE_URL).build()).execute().use {
                if (it.code != 204 && !it.isSuccessful) return@runCatching null
            }
            (System.nanoTime() - start) / 1_000_000
        }.getOrNull()
    }

    /** API keys changed: old reports miss (or wrongly include) sources. */
    fun clearCache() = cache.clear()

    fun cached(ip: String): ReputationReport? = cache[ip]?.takeIf { System.currentTimeMillis() - it.checkedAt < CACHE_MS }

    suspend fun check(ip: String, force: Boolean = false, fallbackProxyPort: Int? = null): ReputationReport {
        if (!force) cached(ip)?.let { return it }
        // Unreadable keys (Keystore) cost the sources that need one, not the whole check: it would block all traffic.
        val keys = try {
            settings.currentKeys()
        } catch (e: dev.resproxy.data.SecretsUnreadableException) {
            dev.resproxy.data.DiagLog.log("reputation: ${e.message}")
            ApiKeys()
        }
        val results = coroutineScope {
            sources(ip, keys, fallbackProxyPort?.let(::proxiedClient)).map { (id, call) ->
                async(Dispatchers.IO) {
                    withTimeoutOrNull(25_000) { runCatching { call() }.getOrElse { SourceResult.failed(id, it.message ?: it.javaClass.simpleName) } }
                        ?: SourceResult.failed(id, "timeout")
                }
            }.awaitAll()
        }
        return ReputationAggregator.aggregate(ip, results).also(::remember)
    }

    /** Not when no source decided: kept, one bad round of the sources blocked traffic for an hour while "retrying". */
    internal fun remember(r: ReputationReport) {
        if (r.verdict != Verdict.UNKNOWN) cache[r.ip] = r
    }

    private fun sources(ip: String, k: ApiKeys, fallback: OkHttpClient?): List<Pair<SourceId, () -> SourceResult>> = buildList {
        fun get(url: String, vararg h: Pair<String, String>) = fetch(fallback, url, *h)
        add(SourceId.IPAPI_IS to {
            val url = "https://api.ipapi.is/".toHttpUrl().newBuilder().addQueryParameter("q", ip)
                .apply { if (k.ipapiIs.isNotBlank()) addQueryParameter("key", k.ipapiIs.trim()) }.build()
            Parsers.ipapiIs(get(url.toString()))
        })
        add(SourceId.PROXYCHECK to {
            val url = "https://proxycheck.io/v2/$ip".toHttpUrl().newBuilder()
                .addQueryParameter("vpn", "1").addQueryParameter("asn", "1").addQueryParameter("risk", "1")
                .apply { if (k.proxycheck.isNotBlank()) addQueryParameter("key", k.proxycheck.trim()) }.build()
            Parsers.proxycheck(get(url.toString()), ip)
        })
        add(SourceId.IP_API to {
            // ip-api.com is cleartext only without a paid key: asked through the exit IP when there is a proxy, so an
            // on-path observer can't tie the real IP to the exit IP (J7). Without one the exit IP is this phone's own.
            val url = "http://ip-api.com/json/$ip?fields=status,message,country,countryCode,regionName,city,isp,org,as,mobile,proxy,hosting,query"
            Parsers.ipApi(if (fallback != null) execute(fallback, Request.Builder().url(url).header("Accept", "application/json").build()) else get(url))
        })
        if (k.abuseIpDb.isNotBlank()) add(SourceId.ABUSEIPDB to {
            Parsers.abuseIpDb(
                get("https://api.abuseipdb.com/api/v2/check?ipAddress=$ip&maxAgeInDays=90", "Key" to k.abuseIpDb.trim())
            )
        })
        if (k.ipqs.isNotBlank()) add(SourceId.IPQS to {
            Parsers.ipqs(get("https://ipqualityscore.com/api/json/ip/${k.ipqs.trim()}/$ip?strictness=1&allow_public_access_points=true"))
        })
        if (k.scamalyticsUser.isNotBlank() && k.scamalyticsKey.isNotBlank()) add(SourceId.SCAMALYTICS to {
            val url = "https://${dev.resproxy.data.scamalyticsApiHost(k.scamalyticsHost)}/v3/${k.scamalyticsUser.trim()}/".toHttpUrl().newBuilder()
                .addQueryParameter("key", k.scamalyticsKey.trim()).addQueryParameter("ip", ip).build()
            Parsers.scamalytics(get(url.toString()))
        })
        Dnsbl.zones.forEach { (id, zone) -> add(id to { Dnsbl.lookup(id, zone, ip) }) }
    }

    /** Direct first; if that fails (e.g. a filtering DNS sinkholes the API host), retry through the proxy. */
    private fun fetch(fallback: OkHttpClient?, url: String, vararg headers: Pair<String, String>): String {
        val req = Request.Builder().url(url).header("Accept", "application/json")
            .apply { headers.forEach { (k, v) -> header(k, v) } }.build()
        return try {
            execute(direct, req)
        } catch (e: IOException) {
            if (fallback == null) throw e
            execute(fallback, req)
        }
    }

    private fun execute(client: OkHttpClient, req: Request): String =
        client.newCall(req).execute().use { r ->
            val body = r.body?.string().orEmpty()
            // Error bodies are parsed only when they're JSON (API error objects), not proxy/HTML errors.
            if (!r.isSuccessful && !body.trimStart().startsWith("{")) throw IOException("HTTP ${r.code}")
            body
        }

    companion object {
        /** The IP-echo answer must be exactly one IPv4 / IPv6 address (whitespace trimmed), else null (D2). */
        fun parseEcho(body: String): String? {
            val t = body.trim()
            if (t.startsWith("[") || '%' in t || dev.resproxy.net.IpLiteral.parse(t) == null) return null
            return t
        }

        private val IP_ECHO = listOf("https://api.ipify.org?format=json", "https://ifconfig.me/ip", "https://icanhazip.com")
        private const val PROBE_URL = "http://connectivitycheck.gstatic.com/generate_204"
        private const val CACHE_MS = 60 * 60 * 1000L
    }
}
