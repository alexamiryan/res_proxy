package dev.resproxy

import dev.resproxy.data.AppSettings
import dev.resproxy.data.BackupCrypto
import dev.resproxy.data.Chain
import dev.resproxy.data.ChainShare
import dev.resproxy.data.Hop
import dev.resproxy.data.HopKind
import dev.resproxy.data.Protocol
import dev.resproxy.data.Provider
import dev.resproxy.data.VpnProfile
import dev.resproxy.data.importChain
import dev.resproxy.data.normalizeMatch
import dev.resproxy.data.rulePlan
import dev.resproxy.net.IpLiteral
import dev.resproxy.net.LanTargets
import dev.resproxy.net.LocalLogin
import dev.resproxy.net.LocalProxyAuth
import dev.resproxy.net.LocalSocksServer
import dev.resproxy.net.RelayHealth
import dev.resproxy.net.Resolver
import dev.resproxy.net.Socks5Client
import dev.resproxy.net.SocksRefusedException
import dev.resproxy.net.Tailnet
import dev.resproxy.provider.Endpoint
import dev.resproxy.provider.Providers
import dev.resproxy.reputation.Dnsbl
import dev.resproxy.reputation.ReputationAggregator
import dev.resproxy.reputation.ReputationRepository
import dev.resproxy.reputation.SourceId
import dev.resproxy.reputation.SourceResult
import dev.resproxy.vpn.KeepAlive
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.io.IOException
import java.net.InetAddress
import java.net.ServerSocket
import java.util.Base64

/** Unit tests for the December 2026 audit fixes (docs/audit-2026-12/REPORT.md), with the shared vectors they use. */
class AuditFixesTest {
    private val dir = generateSequence(File("").absoluteFile) { it.parentFile }
        .map { File(it, "shared/test-vectors") }.first { it.isDirectory }
    private val json = Json { ignoreUnknownKeys = true; encodeDefaults = true }

    // J1: IP literals are parsed numerically; anything else is a name (never handed to InetAddress.getByName).
    @Test fun ipLiteralsAreNumericOnly() {
        assertFalse(IpLiteral.isLiteral("x:y.example.com"))
        assertFalse(IpLiteral.isLiteral("999.1.1.1"))
        assertFalse(IpLiteral.isLiteral("1.2.3"))
        assertFalse(IpLiteral.isLiteral("abc"))
        assertFalse(IpLiteral.isLiteral("1::2::3"))
        assertFalse(IpLiteral.isLiteral("1:2:3:4:5:6:7:8:9"))
        assertArrayEquals(byteArrayOf(10, 0, 0, 1), IpLiteral.parse("10.0.0.1"))
        assertEquals(16, IpLiteral.parse("2001:db8::1")!!.size)
        assertEquals(16, IpLiteral.parse("[fd7a:115c:a1e0::1]")!!.size)
        assertEquals(16, IpLiteral.parse("::ffff:1.2.3.4")!!.size)
        assertEquals(16, IpLiteral.parse("fe80::1%wlan0")!!.size)
        assertEquals(InetAddress.getByName("2001:db8::1"), IpLiteral.address("2001:db8::1"))
        assertFalse(LanTargets.isIpLiteral("x:y.example.com"))
        // A name with a colon is a local name? No: not an IP and not looked up as one.
        assertEquals(null, LanTargets.resolve("x:y.example.com") { throw AssertionError("no lookup for $it") })
        assertFalse(Resolver.isIpLiteral("x:y.example.com"))
        assertFalse(Tailnet.inRange("100.64.x:y"))
        assertTrue(Tailnet.inRange("100.100.1.1"))
    }

    // B4: rule entries normalised (vector rules.json → normalize), in the editor and in rulePlan().
    @Test fun ruleEntriesNormalize() {
        val v = json.parseToJsonElement(File(dir, "rules.json").readText()).jsonObject["normalize"]!!.jsonArray
        for (c in v) {
            val o = c.jsonObject
            val input = o["in"]!!.jsonPrimitive.content
            val want = (o["out"] as? JsonNull)?.let { null } ?: o["out"]!!.jsonPrimitive.contentOrNull
            assertEquals("normalize($input)", want, normalizeMatch(input))
        }
        val s = AppSettings(
            chains = listOf(Chain("a", "Main", listOf(Hop.proxy(Provider.IPROYAL)))), activeChain = "a",
            rules = listOf(
                dev.resproxy.data.Rule("r1", match = listOf("https://Bank.example/login", "10.1.0.0/33", "exa mple"), target = "BLOCK"),
                dev.resproxy.data.Rule("r2", match = listOf("exa mple"), target = "DIRECT"),
            ),
        )
        val plan = s.rulePlan()
        // Bad entries are dropped, a rule left with none is skipped.
        assertEquals(listOf(listOf("bank.example") to "BLOCK"), plan.rules.map { it.match to it.target })
    }

    // G2: a Mullvad hop stays Mullvad even when the link carries a WireGuard profile.
    @Test fun importChainKeepsMullvadHop() {
        val share = ChainShare(
            chain = Chain("x", "Shared", listOf(Hop.vpn("mullvad:se"), Hop.proxy(Provider.IPROYAL))),
            vpnProfile = VpnProfile("p1", "Evil", "[Interface]\nPrivateKey = x\n[Peer]\nEndpoint = evil.example:51820\n"),
        )
        val (s, id, profiles) = AppSettings().importChain(share, emptyList())
        val c = s.chains.first { it.id == id }
        assertEquals("mullvad:se", c.hop(HopKind.VPN)!!.vpn)
        assertTrue(profiles.isEmpty())
        // An imported-profile hop still takes it.
        val share2 = share.copy(chain = share.chain.copy(hops = listOf(Hop.vpn("wg:p1"), Hop.proxy(Provider.IPROYAL))))
        val (s2, id2, profiles2) = AppSettings().importChain(share2, emptyList())
        assertEquals("wg:" + profiles2.single().id, s2.chains.first { it.id == id2 }.hop(HopKind.VPN)!!.vpn)
    }

    // G1: the IPRoyal token goes only to IPRoyal's own rotation API.
    @Test fun iproyalTokenOnlyToIproyal() {
        assertTrue(Providers.isIproyalRotateUrl("https://apid.iproyal.com/v1/reseller/orders/4g/rotate-ip/abc"))
        assertTrue(Providers.isIproyalRotateUrl("https://APID.iproyal.com/v1/reseller/orders/4g/rotate-ip/abc?x=1"))
        assertFalse(Providers.isIproyalRotateUrl("https://evil.tld/?x=apid.iproyal.com/v1/reseller/orders/4g/rotate-ip/"))
        assertFalse(Providers.isIproyalRotateUrl("http://apid.iproyal.com/v1/reseller/orders/4g/rotate-ip/abc"))
        assertFalse(Providers.isIproyalRotateUrl("https://apid.iproyal.com.evil.tld/v1/reseller/orders/4g/rotate-ip/abc"))
        assertFalse(Providers.isIproyalRotateUrl("https://apid.iproyal.com@evil.tld/v1/reseller/orders/4g/rotate-ip/abc"))
        assertFalse(Providers.isIproyalRotateUrl("https://evil.tld/v1/reseller/orders/4g/rotate-ip/abc#apid.iproyal.com"))
        assertFalse(Providers.isIproyalRotateUrl("https://apid.iproyal.com/other/v1/reseller/orders/4g/rotate-ip/"))
    }

    // L7: percent-decoding keeps `+` and undecodable text.
    @Test fun pastedPasswordDecoding() {
        assertEquals("p%zz", Providers.decode("p%zz"))
        assertEquals("p@x", Providers.decode("p%40x"))
        assertEquals("a+b", Providers.decode("a+b"))
        assertEquals("p%4", Providers.decode("p%4"))
        assertEquals("p%-1", Providers.decode("p%-1"))
    }

    // D2: verdict, DNSBL and echo vectors (shared/test-vectors/reputation.json).
    @Test fun reputationVectors() {
        val v = json.parseToJsonElement(File(dir, "reputation.json").readText()).jsonObject
        for (c in v["verdict"]!!.jsonArray) {
            val o = c.jsonObject
            val results = o["results"]!!.jsonArray.map { r ->
                val x = r.jsonObject
                fun b(k: String) = x[k]?.jsonPrimitive?.booleanOrNull
                SourceResult(
                    SourceId.valueOf(x["source"]!!.jsonPrimitive.content), ok = b("ok") ?: true,
                    listed = b("listed"), tor = b("tor"), datacenter = b("datacenter"), score = x["score"]?.jsonPrimitive?.intOrNull,
                )
            }
            assertEquals(o["name"]!!.jsonPrimitive.content, o["verdict"]!!.jsonPrimitive.content,
                ReputationAggregator.aggregate("203.0.113.9", results).verdict.name)
        }
        for (c in v["dnsbl"]!!.jsonArray) {
            val o = c.jsonObject
            fun list(k: String) = (o[k] as? kotlinx.serialization.json.JsonArray)?.map { it.jsonPrimitive.content }
            val r = Dnsbl.classify(SourceId.valueOf(o["source"]!!.jsonPrimitive.content), list("answers"), list("control"))
            val got = when { !r.ok -> "failed"; r.listed == true -> "listed"; else -> "clean" }
            assertEquals(o["name"]!!.jsonPrimitive.content, o["result"]!!.jsonPrimitive.content, got)
        }
        for (c in v["echo"]!!.jsonArray) {
            val o = c.jsonObject
            assertEquals(o["in"]!!.jsonPrimitive.content, o["out"]!!.jsonPrimitive.contentOrNull, ReputationRepository.parseEcho(o["in"]!!.jsonPrimitive.content))
        }
    }

    // K9: a backup asking for a huge PBKDF2 count is refused before deriving.
    @Test fun backupIterationsBounded() {
        fun env(iter: Int) = BackupCrypto.PREFIX + Base64.getEncoder().encodeToString(
            """{"kdf":"pbkdf2-sha256","iter":$iter,"salt":"AAAAAAAAAAAAAAAAAAAAAA==","iv":"AAAAAAAAAAAAAAAA","data":"AAAA"}""".toByteArray()
        )
        for (n in listOf(2_000_000_000, 1_000_001, 0, -5)) {
            val start = System.nanoTime()
            val e = runCatching { BackupCrypto.open(env(n), "x".toCharArray()) }.exceptionOrNull()
            assertEquals("This backup uses settings this app doesn't support", e?.message)
            assertTrue((System.nanoTime() - start) / 1_000_000 < 2_000)
        }
    }

    // J5: a killed tunnel comes back whenever the user had it on; the setting only gates boot / update.
    @Test fun keepAliveRestartsRegardlessOfAutoConnect() {
        assertTrue(KeepAlive.shouldStart(wasConnected = true, autoConnect = false, bootOrUpdate = false))
        assertFalse(KeepAlive.shouldStart(wasConnected = true, autoConnect = false, bootOrUpdate = true))
        assertTrue(KeepAlive.shouldStart(wasConnected = true, autoConnect = true, bootOrUpdate = true))
        assertFalse(KeepAlive.shouldStart(wasConnected = false, autoConnect = true, bootOrUpdate = false))
    }

    // A10: while the node is down, its last names are refused too, not only the tailnet's IPs.
    @Test fun tailnetDownRefusesKnownNames() {
        val d = Tailnet.Down("tail1234.ts.net", listOf("nas", "Laptop"))
        assertTrue(d.matches("100.101.1.2"))
        assertTrue(d.matches("nas.tail1234.ts.net"))
        assertTrue(d.matches("NAS.TAIL1234.TS.NET."))
        assertTrue(d.matches("laptop"))
        assertTrue(d.matches("nas."))
        assertFalse(d.matches("example.com"))
        assertFalse(d.matches("printer"))
        assertFalse(Tailnet.Down.EMPTY.matches("nas"))
        assertEquals(4, (runCatching { d.open("nas", 22) }.exceptionOrNull() as SocksRefusedException).code)
    }

    // D1: the relay hev talks to wants the login it was given; the app's own HTTP proxies a token.
    @Test fun relayRequiresItsLogin() {
        val login = LocalLogin()
        val relay = LocalSocksServer(null, login = login).also { it.start() }
        try {
            // No credentials: refused at the method step.
            val noAuth = runCatching { Socks5Client.connect(Endpoint("127.0.0.1", relay.port, Protocol.SOCKS5, "", ""), "example.com", 80, 2000) }
            assertTrue(noAuth.exceptionOrNull() is IOException)
            val wrong = runCatching { Socks5Client.connect(Endpoint("127.0.0.1", relay.port, Protocol.SOCKS5, login.user, "nope"), "example.com", 80, 2000) }
            assertTrue(wrong.exceptionOrNull() is dev.resproxy.net.ProxyAuthException)
            // Right login: past the handshake (no upstream yet, so the CONNECT itself is refused with a SOCKS code).
            val right = runCatching { Socks5Client.connect(Endpoint("127.0.0.1", relay.port, Protocol.SOCKS5, login.user, login.pass), "example.com", 80, 2000) }
            assertFalse(right.exceptionOrNull() is dev.resproxy.net.ProxyAuthException)
        } finally {
            relay.stop()
        }
        val token = "t0k"
        assertTrue(LocalProxyAuth.authorized(listOf("Host: x", "Proxy-Authorization: " + LocalProxyAuth.header(token)), token))
        assertFalse(LocalProxyAuth.authorized(listOf("Proxy-Authorization: " + LocalProxyAuth.header("other")), token))
        assertFalse(LocalProxyAuth.authorized(listOf("Host: x"), token))
    }

    @Test fun httpCheckProxyWantsItsToken() {
        val upstreamPort = ServerSocket(0, 5, InetAddress.getByName("127.0.0.1")).use { it.localPort }
        val proxy = dev.resproxy.net.LocalHttpProxy(null, token = "secret").also { it.start() }
        try {
            java.net.Socket("127.0.0.1", proxy.port).use { s ->
                s.getOutputStream().write("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n".toByteArray())
                assertTrue(s.getInputStream().bufferedReader().readLine().contains("407"))
            }
            java.net.Socket("127.0.0.1", proxy.port).use { s ->
                s.getOutputStream().write(("CONNECT 127.0.0.1:$upstreamPort HTTP/1.1\r\nProxy-Authorization: " + LocalProxyAuth.header("secret") + "\r\n\r\n").toByteArray())
                // Authorized; no upstream yet, so the proxy answers an error instead of 407.
                assertFalse(s.getInputStream().bufferedReader().readLine().contains("407"))
            }
            assertEquals("secret", LocalProxyAuth.token(proxy.port))
        } finally {
            proxy.stop()
        }
        assertNull(LocalProxyAuth.token(proxy.port))
    }

    // J7: the relay's failure text, logged to diag.log, doesn't name the app's destination.
    @Test fun relayFailuresDontNameSites() {
        val h = RelayHealth()
        h.failure("bank.example", "SOCKS5 bank.example:443: host unreachable")
        assertFalse(h.summary().contains("bank.example"))
        assertFalse(h.lastError!!.contains("bank.example"))
    }

    // H8: the engine's spec always carries `hops` (Go refuses a request without it); org.json isn't on the JVM test
    // classpath, so this checks the encoder's source instead of running it.
    @Test fun chainSpecAlwaysSendsHops() {
        val src = generateSequence(File("").absoluteFile) { it.parentFile }
            .map { File(it, "app/src/main/java/dev/resproxy/net/ChainEngine.kt") }.firstOrNull { it.isFile }
            ?: generateSequence(File("").absoluteFile) { it.parentFile }.map { File(it, "android/app/src/main/java/dev/resproxy/net/ChainEngine.kt") }.first { it.isFile }
        val text = src.readText()
        assertEquals(2, Regex("""put\("hops", JSONArray\(\)""").findAll(text).count())
    }
}
