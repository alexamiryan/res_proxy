package dev.resproxy

import dev.resproxy.data.Protocol
import dev.resproxy.net.EngineStall
import dev.resproxy.net.LocalHttpProxy
import dev.resproxy.net.LocalSocksServer
import dev.resproxy.net.RelayHealth
import dev.resproxy.net.Socks5Client
import dev.resproxy.net.Upstream
import dev.resproxy.provider.Endpoint
import dev.resproxy.ui.directLabel
import dev.resproxy.vpn.RuleRunner
import dev.resproxy.vpn.TailnetUi
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import kotlin.concurrent.thread

/** docs/stability-review-d5d9c49.md, Android parts. */
class StabilityFixesTest {

    // S3: failures before the first poll count; one site alone never makes a streak worth a repair.
    @Test fun failuresBeforeThePollCountTowardsTheStreak() {
        var now = 1_000L
        val h = RelayHealth { now }
        val cursor = h.seq
        h.failure("a.test", "x"); now += 100
        h.failure("b.test", "x"); now += 100
        h.failure("c.test", "x")
        now += 25_000 // silence, the poll comes late
        val s = h.streak(cursor)!!
        assertEquals(3, s.failures)
        assertEquals(3, s.hosts)
        assertTrue(h.now() - s.since > 20_000)
    }

    @Test fun oneFailedSiteIsOneHost() {
        val h = RelayHealth { 0L }
        repeat(5) { h.failure("dead.test", "x") }
        assertEquals(1, h.streak()!!.hosts)
    }

    @Test fun successEndsTheStreakInEitherOrder() {
        val h = RelayHealth { 0L }
        h.failure("a.test", "x"); h.failure("b.test", "x"); h.success()
        assertNull("success after the failures", h.streak())
        h.success(); h.failure("a.test", "x"); h.failure("b.test", "x")
        assertEquals("failures after the success", 2, h.streak()!!.failures)
    }

    @Test fun streakStartsAfterTheReadersCursor() {
        val h = RelayHealth { 0L }
        h.failure("a.test", "x"); h.failure("b.test", "x")
        val cursor = h.seq // e.g. the gate closed here
        h.failure("c.test", "x")
        assertEquals(1, h.streak(cursor)!!.failures)
    }

    // S6: an idle open connection no longer hides a stall; progress on existing flows is not a stall.
    @Test fun engineStallSeenDespiteAnIdleConnection() {
        val st = EngineStall()
        var t = 0L
        assertNull(st.tick(t, accepted = 5, relayBytes = 100, appUp = 0, udpOpen = false, judge = true))
        var up = 0L
        var verdict: Long? = null
        while (t < 40_000 && verdict == null) {
            t += 5_000; up += 1_500 // apps keep trying, nothing arrives
            verdict = st.tick(t, 5, 100, up, udpOpen = false, judge = true)
        }
        assertNotNull(verdict)
        assertTrue(t in 30_000..40_000)
        // Rate limit: not again right away.
        assertNull(st.tick(t + 5_000, 5, 100, up + 20_000, false, true))
    }

    @Test fun bigUploadOnAnExistingFlowIsNotAStall() {
        val st = EngineStall()
        var relay = 0L; var up = 0L
        for (t in 0..120_000L step 5_000) {
            relay += 1_000_000; up += 1_000_000
            assertNull(st.tick(t, 1, relay, up, false, true))
        }
    }

    @Test fun sparseDemandAddsUpAcrossWindows() {
        val st = EngineStall()
        var up = 0L
        var verdict: Long? = null
        var t = 0L
        st.tick(t, 1, 0, up, false, true)
        // 400 B every 5 s: never 8 KB in one 30 s window, 8 KB after ~100 s.
        while (t < 200_000 && verdict == null) { t += 5_000; up += 400; verdict = st.tick(t, 1, 0, up, false, true) }
        assertNotNull(verdict)
    }

    @Test fun noStallVerdictWithUdpOrClosedGate() {
        val st = EngineStall()
        for (t in 0..60_000L step 5_000) assertNull(st.tick(t, 1, 0, t, udpOpen = true, judge = true))
        val st2 = EngineStall()
        for (t in 0..60_000L step 5_000) assertNull(st2.tick(t, 1, 0, t, udpOpen = false, judge = false))
    }

    // S7: rule chains that didn't start are retried with a bounded backoff.
    @Test fun ruleChainRetryBackoff() {
        assertEquals(5_000L, RuleRunner.retryDelayMs(1))
        assertEquals(10_000L, RuleRunner.retryDelayMs(2))
        assertEquals(80_000L, RuleRunner.retryDelayMs(5))
        assertEquals(120_000L, RuleRunner.retryDelayMs(6))
        assertEquals(120_000L, RuleRunner.retryDelayMs(50))
    }

    // S11
    @Test fun directLabelFollowsTheTailnet() {
        assertEquals("Direct", directLabel(TailnetUi(enabled = false)))
        assertEquals("Direct · tailnet connecting…", directLabel(TailnetUi(enabled = true, running = true, status = null)))
    }

    // --- S4 / S8 over loopback ---------------------------------------------------------------------------------

    private val servers = mutableListOf<ServerSocket>()
    private var silentPort = 0
    private var slowPort = 0
    private var proxyPort = 0

    private fun serve(handler: (Socket) -> Unit): Int {
        val ss = ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"))
        servers += ss
        thread(isDaemon = true) {
            while (!ss.isClosed) {
                val s = runCatching { ss.accept() }.getOrNull() ?: break
                thread(isDaemon = true) { s.use { runCatching { handler(it) } } }
            }
        }
        return ss.localPort
    }

    @Before fun setUp() {
        // Reads forever, never answers.
        silentPort = serve { s -> s.getInputStream().copyTo(java.io.OutputStream.nullOutputStream()) }
        // Answers each line after 500 ms.
        slowPort = serve { s ->
            val r = BufferedReader(InputStreamReader(s.getInputStream()))
            while (true) { val l = r.readLine() ?: break; Thread.sleep(500); s.getOutputStream().write("echo:$l\n".toByteArray()) }
        }
        // HTTP CONNECT proxy, no auth: "slow.test" goes to the slow echo, anything else to the silent one.
        proxyPort = serve { s ->
            val inp = s.getInputStream()
            val head = readHeadForTest(inp)
            val target = head.lines().first().split(' ')[1]
            val port = if (target.startsWith("slow.test")) slowPort else silentPort
            val t = Socket("127.0.0.1", port)
            s.getOutputStream().write("HTTP/1.1 200 OK\r\n\r\n".toByteArray())
            thread(isDaemon = true) { runCatching { inp.copyTo(t.getOutputStream()) } }
            runCatching { t.getInputStream().copyTo(s.getOutputStream()) }
        }
    }

    @After fun tearDown() = servers.forEach { it.close() }

    private fun readHeadForTest(inp: java.io.InputStream): String {
        val sb = StringBuilder()
        while (!sb.endsWith("\r\n\r\n")) {
            val b = inp.read(); if (b < 0) break
            sb.append(b.toChar())
        }
        return sb.toString()
    }

    private fun upstream() = Upstream(Endpoint("127.0.0.1", proxyPort, Protocol.HTTP, "", ""), timeoutMs = 3000)

    private fun socks(port: Int, host: String) = Socks5Client.connect(Endpoint("127.0.0.1", port, Protocol.SOCKS5, "", ""), host, 443, 3000)

    private fun waitFor(ms: Long, cond: () -> Boolean): Boolean {
        val end = System.currentTimeMillis() + ms
        while (System.currentTimeMillis() < end) { if (cond()) return true; Thread.sleep(20) }
        return cond()
    }

    @Test fun delayedFirstWriteStillGetsTheNoResponseTimer() {
        val h = RelayHealth()
        val bridge = LocalSocksServer(upstream(), h, noResponseMs = 300).start()
        try {
            socks(bridge.port, "silent.test").use { s ->
                Thread.sleep(800) // a preconnect: longer than the timer, nothing sent yet
                assertEquals(0L, h.failed.get())
                s.getOutputStream().write("hi".toByteArray())
                assertTrue("counted while still open", waitFor(2_000) { h.failed.get() == 1L })
                assertEquals(0L, h.ok.get())
            }
            Thread.sleep(200)
            assertEquals("counted once", 1L, h.failed.get())
        } finally { bridge.stop() }
    }

    @Test fun connectionThatNeverSendsHasNoOutcome() {
        val h = RelayHealth()
        val bridge = LocalSocksServer(upstream(), h, noResponseMs = 200).start()
        try {
            socks(bridge.port, "silent.test").use { Thread.sleep(600) }
            Thread.sleep(200)
            assertEquals(0L, h.failed.get())
            assertEquals(0L, h.ok.get())
        } finally { bridge.stop() }
    }

    @Test fun slowReplyWithinTheTimerIsASuccess() {
        val h = RelayHealth()
        val bridge = LocalSocksServer(upstream(), h, noResponseMs = 2_000).start()
        try {
            socks(bridge.port, "slow.test").use { s ->
                Thread.sleep(400)
                s.getOutputStream().write("hi\n".toByteArray())
                s.soTimeout = 3000
                assertEquals("echo:hi", BufferedReader(InputStreamReader(s.getInputStream())).readLine())
            }
            Thread.sleep(200)
            assertEquals(1L, h.ok.get())
            assertEquals(0L, h.failed.get())
        } finally { bridge.stop() }
    }

    // S8: the proxy-only system proxy reports apps' outcomes like the TUN relay.
    @Test fun systemProxyCountsSilentAndAnsweredRequests() {
        val h = RelayHealth()
        val proxy = LocalHttpProxy(upstream(), health = h, noResponseMs = 1_000).start()
        try {
            Socket("127.0.0.1", proxy.port).use { s ->
                s.getOutputStream().write("CONNECT silent.test:443 HTTP/1.1\r\nHost: silent.test:443\r\n\r\n".toByteArray())
                val r = BufferedReader(InputStreamReader(s.getInputStream()))
                assertTrue(r.readLine().contains("200"))
                r.readLine()
                s.getOutputStream().write("hello".toByteArray())
                assertTrue(waitFor(3_000) { h.failed.get() == 1L })
            }
            Socket("127.0.0.1", proxy.port).use { s ->
                s.getOutputStream().write("CONNECT slow.test:443 HTTP/1.1\r\nHost: slow.test:443\r\n\r\n".toByteArray())
                val r = BufferedReader(InputStreamReader(s.getInputStream()))
                assertTrue(r.readLine().contains("200"))
                r.readLine()
                s.getOutputStream().write("x\n".toByteArray())
                s.soTimeout = 3000
                assertEquals("echo:x", r.readLine())
            }
            assertTrue(waitFor(1_000) { h.ok.get() == 1L })
            assertEquals("the slow reply came in time", 1L, h.failed.get())
            assertEquals(2L, h.accepted.get())
        } finally { proxy.stop() }
    }

    @Test fun checkProxyWithoutHealthCountsNothing() {
        val h = RelayHealth()
        val proxy = LocalHttpProxy(upstream(), noResponseMs = 100).start()
        try {
            Socket("127.0.0.1", proxy.port).use { s ->
                s.getOutputStream().write("CONNECT silent.test:443 HTTP/1.1\r\n\r\n".toByteArray())
                s.getOutputStream().write("hello".toByteArray())
                Thread.sleep(400)
            }
            assertEquals(0L, h.failed.get() + h.ok.get() + h.accepted.get())
        } finally { proxy.stop() }
    }
}
