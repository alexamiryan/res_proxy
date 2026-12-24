package dev.resproxy

import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.emptyPreferences
import dev.resproxy.data.Account
import dev.resproxy.data.AccountRepository
import dev.resproxy.data.ApiKeys
import dev.resproxy.data.Provider
import dev.resproxy.data.ProxyType
import dev.resproxy.data.SecretStore
import dev.resproxy.data.SecretsUnreadableException
import dev.resproxy.data.SettingsRepository
import dev.resproxy.data.StaticProxy
import dev.resproxy.data.TailnetRepository
import dev.resproxy.data.Verdict
import dev.resproxy.data.VpnProfile
import dev.resproxy.data.VpnRepository
import dev.resproxy.net.DnsLimiter
import dev.resproxy.net.LocalSocksServer
import dev.resproxy.net.LoopbackServer
import dev.resproxy.net.MullvadClient
import dev.resproxy.net.Tailnet
import dev.resproxy.net.TailnetPeer
import dev.resproxy.net.TailnetRoute
import dev.resproxy.net.TailnetStatus
import dev.resproxy.provider.Providers
import dev.resproxy.push.PushLink
import dev.resproxy.push.PushReceiver
import dev.resproxy.reputation.ReputationReport
import dev.resproxy.reputation.ReputationRepository
import dev.resproxy.vpn.DialWatch
import dev.resproxy.vpn.StartBackoff
import dev.resproxy.vpn.TailnetNames
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread

/** The December 2026 bug hunt's findings in the relays, the tailnet, pushes and the stores (F1–F13). */
class NetFixesTest {

    private val lo: InetAddress = InetAddress.getByName("127.0.0.1")

    private fun waitUntil(ms: Long = 5_000, cond: () -> Boolean): Boolean {
        val end = System.nanoTime() + ms * 1_000_000
        while (System.nanoTime() < end) { if (cond()) return true; Thread.sleep(10) }
        return cond()
    }

    // --- F4: the accept thread ----------------------------------------------------------------------------------

    @Test fun acceptThreadSurvivesAThreadThatCantStart() {
        // What pthread_create failing looks like: an Error out of pool.execute().
        val handled = AtomicInteger()
        val server = object : LoopbackServer("t") {
            override fun handle(client: Socket) { handled.incrementAndGet(); client.getOutputStream().write(1) }
        }
        val real = LoopbackServer::class.java.getDeclaredField("pool").apply { isAccessible = true }
        (real.get(server) as java.util.concurrent.ThreadPoolExecutor).let { pool ->
            val factory = pool.threadFactory
            val failures = AtomicInteger(1)
            pool.setThreadFactory { r -> if (failures.getAndDecrement() > 0) throw OutOfMemoryError("pthread_create") else factory.newThread(r) }
        }
        server.start()
        try {
            Socket(lo, server.port).use { it.soTimeout = 3_000; assertEquals(-1, it.getInputStream().read()) } // refused, not hanging
            Socket(lo, server.port).use { it.soTimeout = 3_000; assertEquals(1, it.getInputStream().read()) } // the next one works
            assertEquals(1, handled.get())
        } finally { server.stop() }
    }

    @Test fun stoppingUnderLoadThrowsNowhere() {
        val uncaught = CopyOnWriteArrayList<Throwable>()
        val before = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { _, e -> uncaught += e }
        try {
            repeat(300) {
                val server = object : LoopbackServer("t") { override fun handle(client: Socket) { client.getInputStream().read() } }
                server.start()
                val clients = (1..5).map { runCatching { Socket(lo, server.port) } }
                server.stop()
                clients.forEach { c -> c.getOrNull()?.close() }
            }
            Thread.sleep(200)
        } finally { Thread.setDefaultUncaughtExceptionHandler(before) }
        assertEquals(emptyList<Throwable>(), uncaught.toList())
    }

    // --- F10: a client gone before the answer -------------------------------------------------------------------

    @Test fun remoteIsClosedWhenTheClientIsGone() {
        val server = object : LoopbackServer("t") {
            override fun handle(client: Socket) = Unit
            fun answer(remote: Socket, write: () -> Unit) = answerOpen(remote, write)
        }
        val ss = ServerSocket(0, 5, lo)
        val remote = Socket(lo, ss.localPort)
        try {
            assertNotNull(runCatching { server.answer(remote) { throw IOException("Broken pipe") } }.exceptionOrNull())
            assertTrue(remote.isClosed)
            val kept = Socket(lo, ss.localPort)
            server.answer(kept) {}
            assertFalse(kept.isClosed)
            kept.close()
        } finally { ss.close(); server.stop() }
    }

    // --- F5: DNS bursts -----------------------------------------------------------------------------------------

    private fun query(name: String, id: Int): ByteArray {
        val out = ByteArrayOutputStream()
        for (n in intArrayOf(id, 0x0100, 1, 0, 0, 0)) { out.write(n shr 8); out.write(n and 0xff) }
        name.split('.').forEach { out.write(it.length); out.write(it.toByteArray()) }
        out.write(0)
        for (n in intArrayOf(1, 1)) { out.write(n shr 8); out.write(n and 0xff) }
        return out.toByteArray()
    }

    private fun id(b: ByteArray) = (b[0].toInt() and 0xff shl 8) or (b[1].toInt() and 0xff)

    @Test fun identicalQuestionsShareOneLookup() {
        val limiter = DnsLimiter()
        val release = CountDownLatch(1)
        val asked = AtomicInteger()
        val run = { t: () -> Unit -> thread(isDaemon = true) { t() }; true }
        val ids = CopyOnWriteArrayList<Int>()
        for (i in 1..20) limiter.submit(query("a.test", i), run, { q -> asked.incrementAndGet(); release.await(); q }) { ids += id(it) }
        release.countDown()
        assertTrue(waitUntil { ids.size == 20 })
        assertEquals(1, asked.get())
        assertEquals((1..20).toSet(), ids.toSet()) // each with its own ID
        // Done: the same question is asked again.
        limiter.submit(query("a.test", 99), run, { q -> asked.incrementAndGet(); q }) { ids += id(it) }
        assertTrue(waitUntil { 99 in ids })
        assertEquals(2, asked.get())
    }

    @Test fun questionsBeyondTheCapGetServfail() {
        val limiter = DnsLimiter(max = 2)
        val release = CountDownLatch(1)
        val run = { t: () -> Unit -> thread(isDaemon = true) { t() }; true }
        val answers = CopyOnWriteArrayList<ByteArray>()
        for (i in 1..3) limiter.submit(query("h$i.test", i), run, { q -> release.await(); q }) { answers += it }
        assertEquals(1, answers.size)
        assertEquals(3, id(answers[0]))
        assertEquals(2, answers[0][3].toInt() and 0xf) // SERVFAIL
        release.countDown()
        assertTrue(waitUntil { answers.size == 3 })
        // No thread to be had: SERVFAIL too, and the question isn't stuck in flight.
        repeat(3) { limiter.submit(query("x.test", 7), { false }, { it }) { answers += it } }
        assertEquals(6, answers.size)
    }

    /** One hanging resolver and an app that keeps resending: a few threads, not one per datagram. */
    @Test fun dnsBurstDoesNotTakeAThreadPerDatagram() {
        val release = CountDownLatch(1)
        val asked = AtomicInteger()
        val relay = LocalSocksServer(null, localDns = { q -> asked.incrementAndGet(); release.await(20, TimeUnit.SECONDS); q })
        relay.start()
        try {
            Socket(lo, relay.port).use { tcp ->
                tcp.soTimeout = 5_000
                val inp = DataInputStream(tcp.getInputStream())
                tcp.getOutputStream().write(byteArrayOf(5, 1, 0)); inp.readFully(ByteArray(2))
                tcp.getOutputStream().write(byteArrayOf(5, 3, 0, 1, 0, 0, 0, 0, 0, 0))
                val r = ByteArray(10).also { inp.readFully(it) }
                val port = (r[8].toInt() and 0xff shl 8) or (r[9].toInt() and 0xff)
                DatagramSocket(0, lo).use { udp ->
                    val head = byteArrayOf(0, 0, 0, 1, 100, 100, 100, 100, 0, 53)
                    for (i in 1..200) {
                        val d = head + query("slow.test", i)
                        udp.send(DatagramPacket(d, d.size, lo, port))
                        if (i % 20 == 0) Thread.sleep(5)
                    }
                    assertTrue(waitUntil { asked.get() > 0 })
                    Thread.sleep(300)
                    assertEquals(1, asked.get())
                    release.countDown()
                    udp.soTimeout = 5_000
                    val p = DatagramPacket(ByteArray(600), 600)
                    udp.receive(p)
                    assertEquals("slow.test", dev.resproxy.net.DnsMessage.question(p.data.copyOfRange(10, p.length))!!.name)
                }
            }
        } finally { release.countDown(); relay.stop() }
    }

    // --- F1 and the dial watchdog --------------------------------------------------------------------------------

    @Test fun startBackoffDoublesToTwoMinutes() {
        val b = StartBackoff()
        assertEquals(listOf(5_000L, 10_000L, 20_000L, 40_000L, 80_000L, 120_000L, 120_000L), List(7) { b.next() })
        b.reset()
        assertEquals(5_000L, b.next())
    }

    private fun st(fails: Long, targets: Int = 1, since: Long = 0, out: Long = 0) =
        TailnetStatus(state = "Running", dialFails = fails, dialFailTargets = targets, dialFailingAt = since, outboundConns = out)

    @Test fun dialWatchRestartsOncePerRunOfFailures() {
        val w = DialWatch {}
        val t = 10_000_000L
        assertFalse(w.check(st(3, 2, since = t), t + 44_000)) // not long enough
        assertFalse(w.check(st(9, 1, since = t), t + 300_000)) // one device: it's probably off
        assertTrue(w.check(st(3, 2, since = t), t + 45_000))
        assertFalse(w.check(st(50, 5, since = t), t + 2_000_000)) // same run
        assertFalse(w.check(st(0), t + 2_000_000)) // a restarted node's counters are zero: still the same run
        assertFalse(w.check(st(9, 3, since = t + 2_000_000), t + 4_000_000))
        assertFalse(w.check(st(0, out = 1), t + 4_000_000)) // a dial worked: the run is over
        assertTrue(w.check(st(3, 2, since = t + 4_000_000), t + 4_045_000))
    }

    @Test fun dialWatchIsQuickerAfterANetworkSwitchAndLimitedOtherwise() {
        val w = DialWatch {}
        val t = 10_000_000L
        w.switched(t)
        assertFalse(w.check(st(3, 1, since = t + 1_000), t + 15_000))
        assertTrue(w.check(st(3, 1, since = t + 1_000), t + 16_000))
        assertFalse(w.check(st(0, out = 1), t + 20_000))
        // Without a switch: at most every 10 minutes.
        assertFalse(w.check(st(9, 3, since = t + 30_000), t + 200_000))
        assertTrue(w.check(st(9, 3, since = t + 30_000), t + 700_000))
        // A node that isn't running has nothing to restart for.
        assertFalse(DialWatch {}.check(st(9, 3, since = t).copy(state = "NeedsLogin"), t + 700_000))
    }

    @Test fun statusCarriesDialFailures() {
        val s = kotlinx.serialization.json.Json { ignoreUnknownKeys = true }.decodeFromString(
            TailnetStatus.serializer(), """{"state":"Running","dialFails":4,"dialFailTargets":2,"dialError":"timeout","dialFailingAt":1700000000000}""",
        )
        assertEquals(4L, s.dialFails)
        assertEquals(2, s.dialFailTargets)
        assertEquals("timeout", s.dialError)
        assertEquals(1700000000000L, s.dialFailingAt)
    }

    // --- F2: remembered names -------------------------------------------------------------------------------------

    @Test fun namesAreRememberedAcrossRestartsAndOnlyOwnDevices() {
        val full = TailnetStatus(state = "Running", magicDnsSuffix = "tail1.ts.net", peers = listOf(
            TailnetPeer(dnsName = "Beta.tail1.ts.net"),
            TailnetPeer(dnsName = "nas.other.ts.net"), // shared in
            TailnetPeer(dnsName = "se-got-wg-001.mullvad.ts.net", mullvad = true),
        ))
        val n = TailnetNames().next(full)
        assertEquals(TailnetNames("tail1.ts.net", setOf("beta")), n)
        assertEquals(n, TailnetNames.parse(n.text()))
        // "Running" before control sent a device: nothing is forgotten. Another tailnet: the old names go.
        assertEquals(n, n.next(TailnetStatus(state = "Running", magicDnsSuffix = "tail1.ts.net")))
        assertEquals(n, n.next(TailnetStatus()))
        assertEquals(TailnetNames("tail2.ts.net"), n.next(TailnetStatus(state = "Running", magicDnsSuffix = "tail2.ts.net")))
        assertEquals(TailnetNames(), TailnetNames.parse(""))
    }

    @Test fun aRunningNodeWithoutDevicesRefusesTheirNames() {
        val opened = mutableListOf<String>()
        val known = mutableSetOf<String>()
        val node = object : TailnetRoute {
            override fun matches(host: String) = host in known
            override fun open(host: String, port: Int): Socket { opened += host; return Socket() }
        }
        val r = Tailnet.Running(node, TailnetNames("tail1.ts.net", setOf("beta")).down())
        assertTrue(r.matches("beta"))
        assertTrue(r.matches("beta.tail1.ts.net"))
        assertFalse(r.matches("example.com"))
        assertFalse(r.matches("printer"))
        assertNotNull(runCatching { r.open("beta", 80) }.exceptionOrNull())
        assertTrue(opened.isEmpty())
        known += "beta"
        r.open("beta", 80)
        assertEquals(listOf("beta"), opened)
    }

    // --- F11: Mullvad's server list ---------------------------------------------------------------------------------

    private val cachedRelay = """{"hostname":"se-got-wg-001","location":"se-got","country":"Sweden","city":"Gothenburg","ipv4":"1.2.3.4","publicKey":"k"}"""

    @Test fun oldServerListIsUsedAtOnce() = runBlocking {
        val hits = AtomicInteger()
        val ss = ServerSocket(0, 20, lo) // accepts, never answers
        val held = CopyOnWriteArrayList<Socket>()
        thread(isDaemon = true) { while (true) { held += runCatching { ss.accept() }.getOrNull() ?: break; hits.incrementAndGet() } }
        val file = File.createTempFile("relays", ".json").apply { writeText("""{"fetchedAt":1,"relays":[$cachedRelay]}""") }
        try {
            val now = java.util.concurrent.atomic.AtomicLong(1_000_000_000_000)
            val c = MullvadClient(file, "http://127.0.0.1:${ss.localPort}") { now.get() }
            val t = System.nanoTime()
            repeat(5) { assertEquals("se-got-wg-001", c.refreshRelays().single().hostname) }
            assertTrue((System.nanoTime() - t) / 1_000_000 < 2_000)
            assertTrue(waitUntil { hits.get() == 1 }) // one refresh in the background
            // It fails (OkHttp may retry the connection itself): not tried again for five minutes.
            ss.close(); held.forEach { it.close() }
            Thread.sleep(500)
            val ss2 = ServerSocket(ss.localPort, 20, lo)
            val again = AtomicInteger()
            thread(isDaemon = true) { while (true) { (runCatching { ss2.accept() }.getOrNull() ?: break).close(); again.incrementAndGet() } }
            try {
                c.refreshRelays(); Thread.sleep(300)
                assertEquals(0, again.get())
                now.addAndGet(5 * 60_000L)
                c.refreshRelays()
                assertTrue(waitUntil { again.get() > 0 })
            } finally { ss2.close() }
        } finally { runCatching { ss.close() }; file.delete() }
    }

    // --- F12: secrets that can't be read -------------------------------------------------------------------------------

    private class MemStore : DataStore<Preferences> {
        private val state = MutableStateFlow(emptyPreferences())
        override val data = state
        override suspend fun updateData(transform: suspend (t: Preferences) -> Preferences): Preferences =
            transform(state.value).also { state.value = it }
    }

    private class FakeSecrets(@Volatile var broken: Boolean = false) : SecretStore() {
        override fun encrypt(plain: String) = "x$plain"
        override fun decrypt(stored: String): String { if (broken) throw IllegalStateException("Keystore"); return stored.drop(1) }
    }

    private suspend fun assertUnreadable(what: String, block: suspend () -> Unit) {
        try {
            block()
        } catch (_: SecretsUnreadableException) {
            return
        }
        fail("$what didn't refuse")
    }

    @Test fun unreadableAccountsAreNeverOverwritten() = runBlocking {
        val store = MemStore(); val secrets = FakeSecrets()
        val repo = AccountRepository(store, secrets)
        assertEquals(emptyMap<Provider, Account>(), repo.all()) // nothing saved isn't "unreadable"
        repo.save(Account(Provider.IPROYAL, "u", "p"))
        val saved = store.data.value
        secrets.broken = true
        assertUnreadable("get") { repo.get(Provider.IPROYAL) }
        assertUnreadable("save") { repo.save(Account(Provider.GEONODE, "g", "p")) }
        assertUnreadable("remove") { repo.remove(Provider.IPROYAL) }
        assertUnreadable("replaceAll") { repo.replaceAll(emptyList()) }
        repo.applyFetched(Account(Provider.IPROYAL, "u", "p"), Account(Provider.IPROYAL, "u", "p", proxies = listOf(StaticProxy("a")))) // quiet
        assertEquals(emptyMap<Provider, Account>(), repo.accounts.first()) // the UI doesn't crash
        assertEquals(saved, store.data.value)
        secrets.broken = false
        assertEquals("u", repo.get(Provider.IPROYAL)!!.username)
        secrets.broken = true
        repo.replaceAll(listOf(Account(Provider.GEONODE, "g", "p")), overwrite = true) // a backup import
        secrets.broken = false
        assertEquals(setOf(Provider.GEONODE), repo.all().keys)
    }

    @Test fun unreadableVpnKeysAndTailnetSecretsAreKept() = runBlocking {
        val store = MemStore(); val secrets = FakeSecrets()
        val vpn = VpnRepository(store, secrets); val settings = SettingsRepository(store, secrets); val tailnet = TailnetRepository(store, secrets)
        vpn.upsert(VpnProfile(id = "1", name = "home", config = "c"))
        settings.setKeys(ApiKeys(scamalyticsKey = "k"))
        val key = tailnet.stateKey()
        tailnet.setAuthKey("tskey")
        val saved = store.data.value
        secrets.broken = true
        assertUnreadable("profiles") { vpn.profiles() }
        assertUnreadable("upsert") { vpn.upsert(VpnProfile(id = "2", name = "x", config = "c")) }
        assertUnreadable("remove") { vpn.remove("1") }
        assertUnreadable("saveProfiles") { vpn.saveProfiles(emptyList()) }
        assertUnreadable("currentKeys") { settings.currentKeys() }
        assertUnreadable("setKeys") { settings.setKeys(ApiKeys()) }
        assertUnreadable("stateKey") { tailnet.stateKey() } // a new one would orphan the node
        assertUnreadable("setAuthKey") { tailnet.setAuthKey("other") }
        assertNull(tailnet.authKey.first())
        assertEquals(emptyList<VpnProfile>(), vpn.profiles.first())
        assertEquals(saved, store.data.value)
        secrets.broken = false
        assertEquals(key, tailnet.stateKey())
        assertEquals("home", vpn.profiles().single().name)
    }

    // --- F13: balances and the proxy list ----------------------------------------------------------------------------

    @Test fun fetchedProxiesDontUndoEditsMadeMeanwhile() = runBlocking {
        val pasted = StaticProxy("pasted", ProxyType.ISP, host = "1.1.1.1")
        val deleted = StaticProxy("deleted", ProxyType.ISP, host = "2.2.2.2")
        val remote = StaticProxy("r1", ProxyType.MOBILE, host = "m1", remoteId = "1")
        val gone = StaticProxy("r2", ProxyType.MOBILE, host = "m2", remoteId = "2")
        val asked = Account(Provider.IPROYAL, "u", "p", proxies = listOf(pasted, deleted, remote, gone))
        val fetched = asked.copy(proxies = listOf(
            pasted.copy(expiresAt = 5), deleted.copy(expiresAt = 6), remote.copy(host = "m1b"), StaticProxy("r3", ProxyType.MOBILE, host = "m3", remoteId = "3"),
        ))
        // Meanwhile the user renamed one, deleted one and added one.
        val added = StaticProxy("added", ProxyType.ISP, host = "3.3.3.3")
        val current = listOf(pasted.copy(name = "mine"), remote, gone, added)
        assertEquals(
            listOf(pasted.copy(name = "mine", expiresAt = 5), remote.copy(host = "m1b"), added, fetched.proxies[3]),
            Providers.applyFetched(current, asked.proxies, fetched.proxies),
        )
        val repo = AccountRepository(MemStore(), FakeSecrets())
        repo.save(asked.copy(proxies = current))
        repo.applyFetched(asked, fetched)
        assertEquals(listOf("pasted", "r1", "added", "r3"), repo.get(Provider.IPROYAL)!!.proxies.map { it.id })
        // Another login was saved meanwhile: the answer belongs to the old one. A removed account stays removed.
        repo.save(Account(Provider.IPROYAL, "other", "p"))
        repo.applyFetched(asked, fetched)
        assertEquals(Account(Provider.IPROYAL, "other", "p"), repo.get(Provider.IPROYAL))
        repo.remove(Provider.IPROYAL)
        repo.applyFetched(asked, fetched)
        assertNull(repo.get(Provider.IPROYAL))
    }

    // --- F7: the accept window ---------------------------------------------------------------------------------------

    @Test fun aWindowPastItsEndRefusesSessions() {
        val out = ByteArrayOutputStream()
        val closed = CountDownLatch(1)
        val link = object : PushLink {
            override val input: InputStream = ByteArrayInputStream(ByteArray(0))
            override val output: OutputStream = out
            override val via = "Wi-Fi"
            override val peer = "192.168.1.5"
            override fun timeout(ms: Int) {}
            override fun close() { closed.countDown() }
        }
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        try {
            val shown = AtomicInteger()
            PushReceiver(scope, { "Tablet" }, { null }, { shown.incrementAndGet() }, { _, _, _, _ -> fail("a push") }, { false }).accept(link)
            assertTrue(closed.await(5, TimeUnit.SECONDS))
            assertTrue(out.toString("UTF-8").contains("Not accepting configs any more"))
            assertEquals(0, shown.get())
        } finally { scope.cancel() }
    }

    // --- Reputation ----------------------------------------------------------------------------------------------------

    @Test fun undecidedReportsAreNotCached() {
        val repo = ReputationRepository(SettingsRepository(MemStore(), FakeSecrets()))
        fun report(v: Verdict) = ReputationReport("9.9.9.9", v, emptyList(), emptyList(), null, 0, System.currentTimeMillis())
        repo.remember(report(Verdict.UNKNOWN))
        assertNull(repo.cached("9.9.9.9"))
        repo.remember(report(Verdict.CLEAN))
        assertEquals(Verdict.CLEAN, repo.cached("9.9.9.9")!!.verdict)
    }

    /** Schema 5: the old 3-day default for expiry warnings becomes 5; other numbers stay. */
    @Test fun expiryWarningDaysAreUpgraded() {
        val repo = SettingsRepository(MemStore(), FakeSecrets())
        assertEquals(5, repo.upgrade(dev.resproxy.data.AppSettings(schema = 4, lowDays = 3)).lowDays)
        assertEquals(7, repo.upgrade(dev.resproxy.data.AppSettings(schema = 4, lowDays = 7)).lowDays)
        assertEquals(3, repo.upgrade(dev.resproxy.data.AppSettings(schema = 5, lowDays = 3)).lowDays)
    }
}
