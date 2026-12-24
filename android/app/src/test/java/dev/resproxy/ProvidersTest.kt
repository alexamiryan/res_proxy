package dev.resproxy

import dev.resproxy.data.Account
import dev.resproxy.data.AppSettings
import dev.resproxy.data.Profile
import dev.resproxy.data.Provider
import dev.resproxy.data.ProxyType
import dev.resproxy.data.StaticProxy
import dev.resproxy.provider.Balance
import dev.resproxy.provider.Providers
import dev.resproxy.provider.keepingFrom
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/** `shared/test-vectors/providers.json` plus Android-only checks of proxy selection and low-balance alerts. */
class ProvidersTest {
    private val dir = generateSequence(File("").absoluteFile) { it.parentFile }
        .map { File(it, "shared/test-vectors") }.first { it.isDirectory }
    private val json = Json { ignoreUnknownKeys = true; encodeDefaults = true }
    private val v by lazy { json.parseToJsonElement(File(dir, "providers.json").readText()).jsonObject }

    /** Only the fields a vector lists are compared. */
    private fun assertProxy(name: String, want: JsonObject, got: StaticProxy) {
        val g = json.encodeToJsonElement(StaticProxy.serializer(), got).jsonObject
        for ((k, value) in want) assertEquals("$name: $k", value, g[k])
    }

    @Test fun pastedLists() {
        for (c in v["paste"]!!.jsonArray) {
            val o = c.jsonObject
            val name = o["name"]!!.jsonPrimitive.content
            val got = Providers.parseProxyList(
                o["text"]!!.jsonPrimitive.content,
                Provider.valueOf(o["provider"]!!.jsonPrimitive.content), ProxyType.valueOf(o["type"]!!.jsonPrimitive.content),
            )
            val want = o["proxies"]!!.jsonArray
            assertEquals(name, want.size, got.size)
            want.forEachIndexed { i, w -> assertProxy(name, w.jsonObject, got[i]) }
        }
    }

    @Test fun ipRoyalMe() {
        val o = v["iproyalMe"]!!.jsonObject
        assertEquals(o["trafficLeftBytes"]!!.jsonPrimitive.long, Providers.parseIpRoyalMe(o["body"].toString()))
    }

    @Test fun ipRoyalOrders() {
        val o = v["iproyalOrders"]!!.jsonObject
        val got = Providers.parseIpRoyalOrders(o["body"].toString())
        assertEquals(o["url"]!!.jsonPrimitive.content, Providers.IPROYAL_ORDERS_URL)
        val want = o["orders"]!!.jsonArray
        assertEquals(want.size, got.size)
        want.forEachIndexed { i, w ->
            val x = w.jsonObject
            assertEquals(x["id"]!!.jsonPrimitive.content, got[i].id)
            assertEquals(x["type"]!!.jsonPrimitive.content, got[i].type.name)
            assertEquals(x["expiresAt"]!!.jsonPrimitive.long, got[i].expiresAt)
            assertEquals(x["hosts"]!!.jsonArray.map { it.jsonPrimitive.content }, got[i].hosts)
            assertEquals(x["location"]!!.jsonPrimitive.content, got[i].location)
        }
        // Proxies named in an order take its expiry; others keep theirs.
        val ps = listOf(StaticProxy(id = "a", host = "191.116.125.249"), StaticProxy(id = "b", host = "10.0.0.9"))
        val applied = Providers.applyOrders(ps, got)
        assertEquals(got[0].expiresAt, applied[0].expiresAt)
        assertEquals(0L, applied[1].expiresAt)
    }

    @Test fun mobileproxySpace() {
        val o = v["mobileproxyList"]!!.jsonObject
        val got = Providers.parseMobileproxyList(o["body"].toString())
        val want = o["proxies"]!!.jsonArray
        assertEquals(want.size, got.size)
        want.forEachIndexed { i, w -> assertProxy("mobileproxy $i", w.jsonObject, got[i]) }
        val b = v["mobileproxyBalance"]!!.jsonObject
        assertEquals(b["balance"]!!.jsonPrimitive.content.toDouble(), Providers.parseMobileproxyBalance(b["body"].toString()), 0.001)
        val e = v["mobileproxyError"]!!.jsonObject
        val err = runCatching { Providers.parseMobileproxyList(e["body"].toString()) }.exceptionOrNull()
        assertEquals(e["error"]!!.jsonPrimitive.content, err?.message)
    }

    @Test fun geonodeUsage() {
        val o = v["geonodeUsage"]!!.jsonObject
        assertEquals(o["leftBytes"]!!.jsonPrimitive.long to o["totalBytes"]!!.jsonPrimitive.long, Providers.parseGeonodeTraffic(o["body"].toString()))
        // Used more than bought = nothing left; without the total there's no figure (never the used traffic as "left").
        assertEquals(0L to 1_000_000_000L, Providers.parseGeonodeTraffic("""{"data":{"bandwidth":{"data":{"default":2000000000,"totalBandwidthInGB":1}}}}"""))
        assertTrue(runCatching { Providers.parseGeonodeTraffic("""{"data":{"bandwidth":{"data":{"default":2000000000}}}}""") }.isFailure)
    }

    @Test fun refreshKeepsHandAddedProxiesAndLocalIds() {
        val cur = listOf(
            StaticProxy(id = "mine", type = ProxyType.MOBILE, host = "h"),
            StaticProxy(id = "local1", type = ProxyType.MOBILE, host = "old", remoteId = "123"),
            StaticProxy(id = "gone", type = ProxyType.MOBILE, host = "x", remoteId = "999"),
            StaticProxy(id = "isp", type = ProxyType.ISP, host = "i", remoteId = "123"),
        )
        val fresh = listOf(StaticProxy(id = "mps123", type = ProxyType.MOBILE, host = "new", remoteId = "123"))
        val got = Providers.mergeRemote(cur, ProxyType.MOBILE, fresh)
        assertEquals(listOf("mine", "isp", "local1"), got.map { it.id })
        assertEquals("new", got.last().host)
    }

    @Test fun staticSelection() {
        val a = Account(
            Provider.IPROYAL, "user", "pass",
            proxies = listOf(StaticProxy(id = "1", host = "a", httpPort = 12323), StaticProxy(id = "2", host = "b", httpPort = 12323)),
        )
        val s = AppSettings(proxyType = ProxyType.ISP, proxyId = "2", sessionId = "sess")
        val p = Profile.from(a, s, "sess")
        assertEquals("b", p.static?.host)
        assertTrue(p.isStatic)
        assertFalse(p.sticky)
        assertEquals("", p.sessionId)
        // A removed proxy falls back to the first one.
        assertEquals("a", Profile.from(a, s.copy(proxyId = "zz"), "").static?.host)
        // Residential stays as it was.
        assertNull(Profile.from(a, s.copy(proxyType = ProxyType.RESIDENTIAL), "sess").static)
        assertTrue(a.ready(ProxyType.ISP))
        assertFalse(a.ready(ProxyType.MOBILE))
        assertTrue(s.ipLocked)
        assertFalse(s.copy(proxyType = ProxyType.MOBILE).ipLocked)
    }

    @Test fun lowBalanceAlerts() {
        val now = 1_800_000_000_000L
        val day = 86_400_000L
        val a = Account(
            Provider.IPROYAL, "u", "p",
            proxies = listOf(
                StaticProxy(id = "soon", host = "a", expiresAt = now + 2 * day),
                StaticProxy(id = "later", host = "b", expiresAt = now + 20 * day),
                StaticProxy(id = "unknown", type = ProxyType.MOBILE, host = "c"),
            ),
        )
        val b = Balance(Provider.IPROYAL, trafficLeftBytes = 500_000_000, mobileExpiry = now - 1)
        val s = AppSettings()
        val keys = Providers.dueAlerts(s, listOf(a), mapOf(Provider.IPROYAL to b), now).map { it.key }
        assertEquals(listOf("IPROYAL:traffic", "IPROYAL:exp:soon", "IPROYAL:exp:unknown"), keys)
        assertTrue(Providers.dueAlerts(s.copy(balanceAlerts = false), listOf(a), mapOf(Provider.IPROYAL to b), now).isEmpty())
        val plenty = b.copy(trafficLeftBytes = 5 * Providers.GB, mobileExpiry = null)
        assertEquals(listOf("IPROYAL:exp:soon"), Providers.dueAlerts(s, listOf(a), mapOf(Provider.IPROYAL to plenty), now).map { it.key })
    }

    /** Proxies of one order expire together: one alert, not one each. */
    @Test fun proxiesOfOneOrderAlertOnce() {
        val now = 1_800_000_000_000L
        val day = 86_400_000L
        val a = Account(Provider.IPROYAL, "", "", proxies = (1..5).map { StaticProxy(id = "p$it", host = "h$it", expiresAt = now + 5 * day - 1) } +
            StaticProxy(id = "later", host = "x", expiresAt = now + 5 * day))
        val due = Providers.dueAlerts(AppSettings(), listOf(a), emptyMap(), now)
        assertEquals(listOf("IPROYAL:exp:p1"), due.map { it.key })
        assertEquals("5 ISP (static) proxies expire in 4 days", due[0].text)
    }

    @Test fun expiryHintAsksForTheMainToken() {
        val p = StaticProxy(id = "i", host = "h")
        val a = Account(Provider.IPROYAL, "", "", proxies = listOf(p))
        assertTrue(Providers.expiryHint(a, p, null)!!.contains("Main API token"))
        assertNull(Providers.expiryHint(a, p.copy(expiresAt = 5), null))
        assertNull(Providers.expiryHint(a.copy(apiToken2 = "t"), p, null))
        assertNull(Providers.expiryHint(a.copy(provider = Provider.GEONODE), p, null))
    }

    /** 5% of the traffic bought and the user's MB limit: one alert at a time, for the lowest limit crossed. */
    @Test fun fivePercentAlert() {
        val a = Account(Provider.GEONODE, "u", "p")
        fun keys(leftMb: Long, totalGb: Long?) = Providers.dueAlerts(
            AppSettings(), listOf(a),
            mapOf(Provider.GEONODE to Balance(Provider.GEONODE, trafficLeftBytes = leftMb * 1_000_000, trafficTotalBytes = totalGb?.times(Providers.GB))), 0,
        ).map { it.key }
        assertEquals(emptyList<String>(), keys(3000, 60))
        assertEquals(listOf("GEONODE:traffic5"), keys(2999, 60))
        assertEquals(listOf("GEONODE:traffic"), keys(521, 60))
        // A small plan: the MB limit comes first, then 5%.
        assertEquals(listOf("GEONODE:traffic"), keys(900, 10))
        assertEquals(listOf("GEONODE:traffic5"), keys(400, 10))
        assertEquals(emptyList<String>(), keys(2999, null))
    }

    /** ISP / mobile lists, tokens and the new settings survive a backup (Android → Android). */
    @Test fun backupKeepsProxiesAndNewSettings() {
        val acc = Account(
            Provider.IPROYAL, "u", "p", apiToken = "t1", apiToken2 = "t2",
            proxies = listOf(
                StaticProxy(id = "i1", name = "Pixel 8", host = "1.2.3.4", httpPort = 12323, socksPort = 12324, username = "a", password = "b", expiresAt = 5),
                StaticProxy(id = "m1", type = ProxyType.MOBILE, host = "m.example", httpPort = 7001, rotateUrl = "https://x/rot", remoteId = "9"),
            ),
        )
        val s = AppSettings(
            proxyType = ProxyType.ISP, proxyId = "i1", keepIp = setOf(ProxyType.ISP, ProxyType.MOBILE),
            balanceAlerts = false, lowTrafficMb = 300, lowDays = 7,
        )
        val payload = dev.resproxy.data.BackupPayload(createdAt = 1, settings = s, accounts = listOf(acc, Account(Provider.MOBILEPROXY, apiToken = "mps")))
        val back = dev.resproxy.data.BackupCrypto.open(dev.resproxy.data.BackupCrypto.seal(payload, "pw".toCharArray()), "pw".toCharArray())
        assertEquals(payload, back)
    }

    @Test fun failedFetchKeepsLastFigures() {
        val prev = Balance(Provider.IPROYAL, trafficLeftBytes = 500, ispExpiry = 9, fetchedAt = 1)
        val failed = Balance(Provider.IPROYAL, fetchedAt = 2, error = "IPRoyal API error 502")
        val kept = failed.keepingFrom(prev)
        assertEquals(500L, kept.trafficLeftBytes)
        assertEquals(9L, kept.ispExpiry)
        assertEquals("IPRoyal API error 502", kept.error)
        // A clean fetch replaces everything (a figure the provider stopped reporting goes away).
        assertNull(Balance(Provider.IPROYAL, fetchedAt = 3).keepingFrom(prev).trafficLeftBytes)
    }

    @Test fun oldBackupsGetDefaults() {
        val s = json.decodeFromString(AppSettings.serializer(), """{"provider":"IPROYAL"}""")
        assertEquals(ProxyType.RESIDENTIAL, s.proxyType)
        assertEquals(setOf(ProxyType.ISP), s.keepIp)
        val a = json.decodeFromString(Account.serializer(), """{"provider":"MOBILEPROXY","apiToken":"t"}""")
        assertTrue(a.proxies.isEmpty())
        assertEquals("", a.apiToken2)
    }
}
