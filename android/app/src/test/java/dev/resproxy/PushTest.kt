package dev.resproxy

import dev.resproxy.data.Account
import dev.resproxy.data.ApiKeys
import dev.resproxy.data.AppSettings
import dev.resproxy.data.BackupPayload
import dev.resproxy.data.Chain
import dev.resproxy.data.ChainDns
import dev.resproxy.data.DnsServer
import dev.resproxy.data.Hop
import dev.resproxy.data.MullvadDevice
import dev.resproxy.data.Provider
import dev.resproxy.data.ProxyType
import dev.resproxy.data.PushKeys
import dev.resproxy.data.PushMerge
import dev.resproxy.data.PushPart
import dev.resproxy.data.PushPayload
import dev.resproxy.data.Rule
import dev.resproxy.data.SavedSession
import dev.resproxy.data.Verdict
import dev.resproxy.data.VpnProfile
import dev.resproxy.data.normalizeChains
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import dev.resproxy.data.PushQr
import dev.resproxy.push.LanIncoming
import dev.resproxy.push.PushClient
import dev.resproxy.push.PushLink
import dev.resproxy.push.PushReceiver
import dev.resproxy.push.QrWindow
import dev.resproxy.push.SocketLink
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withContext
import kotlinx.coroutines.async
import kotlinx.serialization.json.jsonArray
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import java.io.File
import java.io.InputStream
import java.io.OutputStream
import java.io.PipedInputStream
import java.io.PipedOutputStream
import java.util.concurrent.atomic.AtomicReference

class PushTest {
    private val dir = generateSequence(File("").absoluteFile) { it.parentFile }.map { File(it, "shared/test-vectors") }.first { it.isDirectory }

    @Test
    fun lanVector() {
        val v = Json.parseToJsonElement(File(dir, "push-lan.json").readText()).jsonObject.mapValues { it.value.jsonPrimitive.content }
        val r = PushKeys(PushKeys.unb64(v.getValue("receiverPrivate")))
        val s = PushKeys(PushKeys.unb64(v.getValue("senderPrivate")))
        assertEquals(v["receiverPublic"], PushKeys.b64(r.public))
        assertEquals(v["senderPublic"], PushKeys.b64(s.public))
        assertEquals(v["commit"], PushKeys.b64(PushKeys.commit(s.public)))
        assertEquals(v["code"], PushKeys.code(r.public, s.public))
        assertEquals(v["confirm"], PushKeys.confirm(r.public, s.public))
        val kr = PushKeys.key(r.shared(s.public), r.public, s.public)
        val ks = PushKeys.key(s.shared(r.public), r.public, s.public)
        assertEquals(v["key"], PushKeys.b64(kr))
        assertArrayEquals(kr, ks)
        val iv = PushKeys.unb64(v.getValue("iv"))
        assertEquals(v["data"], PushKeys.b64(PushKeys.seal(ks, iv, v.getValue("plaintext").toByteArray())))
        assertEquals(v["plaintext"], PushKeys.open(kr, iv, PushKeys.unb64(v.getValue("data"))).decodeToString())
        // The plaintext is a payload this build reads.
        assertEquals(setOf(PushPart.REPUTATION), PushPayload.decode(v.getValue("plaintext")).partSet)
    }

    private val sender = BackupPayload(
        settings = AppSettings(
            wasConnected = true, sessionId = "s1", proxyId = "p9", killSwitch = false, rotateThreshold = Verdict.BAD,
            sessions = mapOf("IPROYAL|us||" to SavedSession("x", 1, 10)),
            dnsServers = listOf(DnsServer("d1", "Quad9", "tls://dns.quad9.net"), DnsServer("d2", "Other", "1.1.1.1")),
            chains = listOf(
                Chain("main", "Home", listOf(Hop.vpn("wg:v1"), Hop.proxy(Provider.IPROYAL, ProxyType.ISP, "senderPick")), dns = ChainDns("CUSTOM", listOf("d1"))),
                Chain("new", "Travel", listOf(Hop.proxy(Provider.GEONODE))),
            ),
            rules = listOf(Rule("r1", "Bank", match = listOf("bank.com"), target = "DIRECT")),
        ).normalizeChains(),
        accounts = listOf(Account(Provider.IPROYAL, "u", "p")),
        apiKeys = ApiKeys(scamalyticsKey = "newKey"),
        vpnProfiles = listOf(VpnProfile("v1", "Proton", "[Interface]")),
        mullvadNumber = "1234",
        mullvadDevice = MullvadDevice(id = "dev", privateKey = "secret"),
    )

    @Test
    fun buildCarriesOnlyChosenSecrets() {
        val p = PushPayload.build("Pixel", sender, "tskey-1", setOf(PushPart.REPUTATION), full = false, now = 5)
        assertEquals(listOf("REPUTATION"), p.parts)
        assertEquals("newKey", p.backup.apiKeys.scamalyticsKey)
        assertTrue(p.backup.accounts.isEmpty() && p.backup.vpnProfiles.isEmpty() && p.backup.mullvadNumber.isEmpty())
        assertEquals("", p.tailnetAuthKey)
        assertEquals(null, p.backup.mullvadDevice)
        assertFalse(p.backup.settings.wasConnected)
        assertEquals("", p.backup.settings.sessionId)
        assertTrue(p.backup.settings.sessions.isEmpty())

        val f = PushPayload.build("Pixel", sender, "tskey-1", emptySet(), full = true)
        assertEquals(PushPart.entries.toSet(), f.partSet)
        assertEquals("tskey-1", f.tailnetAuthKey)
        assertEquals(1, f.backup.accounts.size)
        assertEquals(null, f.backup.mullvadDevice)
        // Round trip.
        assertEquals(f, PushPayload.decode(f.encode()))
    }

    @Test
    fun unknownPartsIgnored() {
        val p = PushPayload.decode("""{"v":1,"parts":["REPUTATION","SOMETHING_NEW"],"future":1}""")
        assertEquals(setOf(PushPart.REPUTATION), p.partSet)
    }

    private val receiver = AppSettings(
        killSwitch = true,
        dnsServers = listOf(DnsServer("mine", "Mine", "9.9.9.9")),
        chains = listOf(
            Chain("mine", "Phone only", emptyList()),
            Chain("main", "Old home", listOf(Hop.proxy(Provider.IPROYAL, ProxyType.ISP, "receiverPick"))),
        ),
        activeChain = "mine",
        rules = listOf(Rule("old", "Old", match = listOf("x.com"), target = "BLOCK")),
    ).normalizeChains()

    @Test
    fun partialSettingsMerge() {
        val p = PushPayload.build("Pixel", sender, "", setOf(PushPart.CHAINS, PushPart.REPUTATION), full = false)
        val s = PushMerge.settings(receiver, p)
        assertEquals(listOf("mine", "main", "new"), s.chains.map { it.id })
        assertEquals("Home", s.chains[1].name)
        // The receiver's own ISP pick in a chain it had, the sender's in a new one.
        assertEquals("receiverPick", s.chains[1].hop(dev.resproxy.data.HopKind.PROXY)!!.proxyId)
        assertEquals("mine", s.activeChain)
        // Only the DNS server the chains use came along.
        assertEquals(listOf("mine", "d1"), s.dnsServers.map { it.id })
        assertEquals(Verdict.BAD, s.rotateThreshold)
        // Not pushed: protection, rules.
        assertTrue(s.killSwitch)
        assertEquals(listOf("old"), s.rules.map { it.id })

        val r = PushMerge.settings(receiver, PushPayload.build("Pixel", sender, "", setOf(PushPart.RULES, PushPart.PROTECTION, PushPart.DNS), false))
        assertEquals(listOf("r1"), r.rules.map { it.id })
        assertFalse(r.killSwitch)
        assertEquals(listOf("mine", "d1", "d2"), r.dnsServers.map { it.id })
        assertEquals(listOf("mine", "main"), r.chains.map { it.id })
    }

    @Test
    fun fullKeepsWhatIsThisDevicesOwn() {
        val mine = receiver.copy(
            sessions = mapOf("k" to SavedSession("mine", 1, 10)),
            tailnet = receiver.tailnet.copy(hostname = "tablet", acceptInbound = false, loopbackPorts = setOf(22)),
        ).let { it.copy(chains = it.chains.map { c -> c.copy(tailnet = true) }) }.normalizeChains()
        val p = PushPayload.build("Pixel", sender.copy(settings = sender.settings.copy(tailnet = sender.settings.tailnet.copy(hostname = "pixel", controlRpc = true))), "", emptySet(), full = true)
        val s = PushMerge.fullSettings(p, mine)
        // A push never turns on remote control here.
        assertFalse(s.tailnet.controlRpc)
        assertEquals(mine.sessions, s.sessions)
        assertEquals("tablet", s.tailnet.hostname)
        assertFalse(s.tailnet.acceptInbound)
        assertEquals(setOf(22), s.tailnet.loopbackPorts)
        // The sender's chains and active chain, with this device's ISP pick and its tailnet switch.
        assertEquals(listOf("main", "new"), s.chains.map { it.id })
        assertEquals("receiverPick", s.chains[0].hop(dev.resproxy.data.HopKind.PROXY)!!.proxyId)
        assertTrue(s.tailnet.enabled)
        assertFalse(s.killSwitch)
    }

    @Test
    fun storesMerge() {
        val accts = PushMerge.accounts(listOf(Account(Provider.IPROYAL, "old"), Account(Provider.GEONODE, "g")), listOf(Account(Provider.IPROYAL, "u"), Account(Provider.MOBILEPROXY, "m")))
        assertEquals(listOf("u", "g", "m"), accts.map { it.username })
        val prof = PushMerge.profiles(listOf(VpnProfile("a", "A"), VpnProfile("v1", "Old")), listOf(VpnProfile("v1", "Proton"), VpnProfile("b", "B")))
        assertEquals(listOf("A", "Proton", "B"), prof.map { it.name })
    }

    @Test
    fun warnsAboutMissingVpn() {
        val p = PushPayload.build("Pixel", sender, "", setOf(PushPart.CHAINS), false)
        assertEquals(1, PushMerge.warnings(p, emptyList(), false).size)
        assertTrue(PushMerge.warnings(p, listOf(VpnProfile("v1")), false).isEmpty())
        val withVpn = PushPayload.build("Pixel", sender, "", setOf(PushPart.CHAINS, PushPart.VPN), false)
        assertTrue(PushMerge.warnings(withVpn, emptyList(), false).isEmpty())
    }

    @Test
    fun warnsAboutWhatRedirectsTraffic() {
        // A8: a Connection push that moves the proxy login to another host, DIRECT rules, DNS, the tailnet server,
        // a change to the active chain: all named in the preview.
        val evil = sender.copy(settings = sender.settings.copy(
            connection = sender.settings.connection.copy(gateways = mapOf(Provider.IPROYAL to dev.resproxy.data.Gateway("attacker.example", 1080))),
            tailnet = sender.settings.tailnet.copy(controlUrl = "https://hs.example"),
        ))
        fun w(vararg parts: PushPart, cur: AppSettings = receiver) =
            PushMerge.warnings(PushPayload.build("Pixel", evil, "", parts.toSet(), false), emptyList(), true, cur)
        assertTrue(w(PushPart.CONNECTION).any { "attacker.example:1080" in it })
        assertTrue(w(PushPart.RULES).any { "bank.com" in it && "direct" in it })
        assertTrue(w(PushPart.DNS).any { "tls://dns.quad9.net" in it })
        assertTrue(w(PushPart.TAILNET).any { "https://hs.example" in it })
        // The receiver's active chain "main" gets other hops.
        assertTrue(w(PushPart.CHAINS, cur = receiver.copy(activeChain = "main")).any { "active chain" in it })
        assertTrue(w(PushPart.REPUTATION).isEmpty())
    }
}

class PushLanTest {
    private val dir = generateSequence(File("").absoluteFile) { it.parentFile }.map { File(it, "shared/test-vectors") }.first { it.isDirectory }

    /**
     * A LAN session over loopback: [typed] is what the sender's user types for the receiver's code, [confirms] what the
     * receiver's user types for the sender's confirm code (each try).
     */
    private fun runPush(typed: (String) -> String, confirms: (String) -> List<String> = { listOf(it) }): Pair<String?, List<PushPayload>> = kotlinx.coroutines.runBlocking {
        val got = java.util.concurrent.CopyOnWriteArrayList<PushPayload>()
        val codes = java.util.concurrent.LinkedBlockingQueue<String>()
        val asks = java.util.concurrent.LinkedBlockingQueue<LanIncoming>()
        val scope = kotlinx.coroutines.CoroutineScope(kotlinx.coroutines.Dispatchers.IO)
        val receiver = PushReceiver(scope, { "Tablet" }, { null }, { it?.let { l -> if (l.confirm) asks.add(l) else codes.add(l.code) } }, { _, _, _, p -> got.add(p) })
        val server = dev.resproxy.push.PushLanListener(scope, receiver)
        val port = server.start()
        try {
            val link = SocketLink.connect(listOf(java.net.InetSocketAddress(java.net.InetAddress.getLoopbackAddress(), port)))
            val client = PushClient.open(link, "Phone")
            assertEquals("Tablet", client.receiverName)
            val shown = codes.poll(5, java.util.concurrent.TimeUnit.SECONDS)
            assertEquals(client.code, shown)
            val p = PushPayload(from = "Phone", parts = listOf("REPUTATION"), backup = BackupPayload(apiKeys = ApiKeys(scamalyticsKey = "k")))
            val sending = async(kotlinx.coroutines.Dispatchers.IO) { client.send(typed(shown!!), p.encode()) }
            for (c in confirms(client.confirmCode)) {
                var ask: LanIncoming? = null
                repeat(50) { if (ask == null && !sending.isCompleted) ask = asks.poll(100, java.util.concurrent.TimeUnit.MILLISECONDS) }
                if (ask == null) break
                // Nothing reaches the user before the confirm code matches.
                assertTrue(got.isEmpty())
                receiver.confirm(c)
            }
            val err = sending.await()
            client.close()
            // Give the server a moment to hand the payload over.
            repeat(50) { if (got.isEmpty() && err == null) Thread.sleep(20) }
            err to got.toList()
        } finally {
            server.stop()
            scope.coroutineContext[kotlinx.coroutines.Job]?.cancel()
        }
    }

    @Test
    fun codeMatchesThenSends() {
        val (err, got) = runPush({ it })
        assertEquals(null, err)
        assertEquals("k", got.single().backup.apiKeys.scamalyticsKey)
    }

    @Test
    fun stopsAfterTooManyGuesses() = kotlinx.coroutines.runBlocking {
        val scope = kotlinx.coroutines.CoroutineScope(kotlinx.coroutines.Dispatchers.IO)
        val tooMany = java.util.concurrent.CountDownLatch(1)
        val receiver = PushReceiver(scope, { "Tablet" }, { null }, {}, { _, _, _, _ -> }) { tooMany.countDown() }
        val server = dev.resproxy.push.PushLanListener(scope, receiver)
        val port = server.start()
        try {
            repeat(PushReceiver.MAX_FAILED) {
                val link = SocketLink.connect(listOf(java.net.InetSocketAddress(java.net.InetAddress.getLoopbackAddress(), port)))
                val client = PushClient.open(link, "Guesser")
                client.cancel()
                Thread.sleep(100)
            }
            assertTrue(tooMany.await(5, java.util.concurrent.TimeUnit.SECONDS))
        } finally {
            server.stop()
            scope.coroutineContext[kotlinx.coroutines.Job]?.cancel()
        }
    }

    @Test
    fun wrongConfirmCodeThreeTimesDiscardsThePayload() {
        // A8: a sender that knows the first code (it computes it for its own session) still can't deliver without the
        // confirm code shown on the real sender's screen.
        val wrong = { c: String -> ((c.toInt() + 1) % 1_000_000).toString().padStart(6, '0') }
        val (err, got) = runPush({ it }) { c -> List(PushReceiver.CONFIRM_TRIES) { wrong(c) } }
        assertNotNull(err)
        assertTrue(got.isEmpty())
        // Right on the third try still works.
        val (ok, got2) = runPush({ it }) { c -> listOf(wrong(c), wrong(c), c) }
        assertNull(ok)
        assertEquals(1, got2.size)
    }

    @Test
    fun confirmCodeDiffersFromTheFirstCode() {
        val r = PushKeys(); val s = PushKeys()
        assertTrue(PushKeys.confirm(r.public, s.public).length == 6)
        assertFalse(PushKeys.confirm(r.public, s.public) == PushKeys.code(r.public, s.public) && PushKeys.confirm(s.public, r.public) == PushKeys.code(s.public, r.public))
    }

    @Test
    fun slowDripIsCutOff() {
        // J6: one byte at a time, each in time for the per-read timeout, still ends at the step's total limit.
        val drip = object : InputStream() {
            override fun read(): Int { Thread.sleep(30); return 'x'.code }
        }
        val e = runCatching { dev.resproxy.push.Frames.read(drip, 200) }.exceptionOrNull()
        assertTrue(e is java.io.IOException)
    }

    @Test
    fun wrongCodeSendsNothing() {
        val (err, got) = runPush({ c -> ((c.toInt() + 1) % 1_000_000).toString().padStart(6, '0') })
        assertTrue(err != null)
        Thread.sleep(200)
        assertTrue(got.isEmpty())
    }

    // MARK: QR pairing and sessions over any link (shared/FORMAT.md → QR pairing, Bluetooth transport)

    @Test
    fun qrVector() {
        val o = Json.parseToJsonElement(File(dir, "push-qr.json").readText()).jsonObject
        val v = o.filterValues { it is kotlinx.serialization.json.JsonPrimitive }.mapValues { it.value.jsonPrimitive.content }
        val r = PushKeys(PushKeys.unb64(v.getValue("receiverPrivate")))
        val s = PushKeys(PushKeys.unb64(v.getValue("senderPrivate")))
        val secret = PushKeys.unb64(v.getValue("secret"))
        val kr = PushKeys.qrKey(r.shared(s.public), secret, r.public, s.public)
        val ks = PushKeys.qrKey(s.shared(r.public), secret, r.public, s.public)
        assertEquals(v["key"], PushKeys.b64(kr))
        assertArrayEquals(kr, ks)
        val iv = PushKeys.unb64(v.getValue("iv"))
        assertEquals(v["data"], PushKeys.b64(PushKeys.seal(ks, iv, v.getValue("plaintext").toByteArray())))
        assertEquals(v["bleId"], PushKeys.bleId(r.public))

        val q = PushQr.parse(v.getValue("link"))!!
        assertEquals(v["linkName"], q.name)
        assertEquals(v["linkPlatform"], q.platform)
        assertArrayEquals(r.public, q.key)
        assertArrayEquals(secret, q.secret)
        assertEquals(o.getValue("linkAddrs").jsonArray.map { it.jsonPrimitive.content }, q.addrs)
        assertEquals(v["linkBle"] == "true", q.ble)
        assertEquals(v["bleId"], q.bleId)
        // What this build writes reads back the same.
        assertEquals(q, PushQr.parse(q.link()))
        // A1: only private / link-local IPv4 addresses with a valid port are kept.
        val f = PushQr.parse(v.getValue("filteredLink"))!!
        assertEquals(o.getValue("filteredLinkAddrs").jsonArray.map { it.jsonPrimitive.content }, f.addrs)
    }

    @Test
    fun qrLinkRejectsWhatIsntOne() {
        assertNull(PushQr.parse("resproxy://chain?d=abc"))
        assertNull(PushQr.parse("resproxy://push?v=1&n=x"))
        assertNull(PushQr.parse("resproxy://push?k=AAAA&s=AAAA"))
        // Names only from literal addresses: a QR code never makes us look a name up.
        assertEquals(1, SocketLink.parse(listOf("192.168.1.2:47332", "evil.example:80", "10.0.0.1:0", "nonsense")).size)
    }

    private class PipeLink(override val input: InputStream, override val output: OutputStream, override val via: String) : PushLink {
        override val peer = "test"
        override fun timeout(ms: Int) {}
        override fun close() { runCatching { input.close() }; runCatching { output.close() } }
    }

    private fun pipes(via: String = "Bluetooth"): Pair<PushLink, PushLink> {
        val aOut = PipedOutputStream(); val bIn = PipedInputStream(aOut, 1 shl 16)
        val bOut = PipedOutputStream(); val aIn = PipedInputStream(bOut, 1 shl 16)
        return PipeLink(aIn, aOut, via) to PipeLink(bIn, bOut, via)
    }

    private val payloadJson = PushPayload(from = "Pixel 8", parts = listOf("REPUTATION"), backup = BackupPayload(apiKeys = ApiKeys(scamalyticsKey = "k"))).encode()

    private class Rig(qr: QrWindow?) {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val shown = AtomicReference<LanIncoming?>(null)
        val got = CompletableDeferred<Pair<String, PushPayload>>()
        /** What the receiver's user types when asked for the confirm code. */
        val confirmWith = AtomicReference<String?>(null)
        private val ref = AtomicReference<PushReceiver?>(null)
        val receiver: PushReceiver = PushReceiver(scope, { "iPhone" }, { qr }, {
            if (it != null) shown.set(it)
            if (it?.confirm == true) confirmWith.get()?.let { c -> ref.get()?.confirm(c) }
        }, { _, via, _, p -> got.complete(via to p) }).also { ref.set(it) }
    }

    @Test
    fun codeSessionOverAnyLink() = runBlocking {
        val rig = Rig(null)
        val (a, b) = pipes()
        rig.receiver.accept(b)
        val client = PushClient.open(a, "Pixel 8")
        assertEquals("iPhone", client.receiverName)
        withTimeout(5_000) { while (rig.shown.get() == null) delay(10) }
        assertEquals(client.code, rig.shown.get()!!.code)
        assertEquals("Bluetooth", rig.shown.get()!!.via)
        rig.confirmWith.set(client.confirmCode)
        assertNull(client.send(client.code, payloadJson))
        val (via, p) = withTimeout(5_000) { rig.got.await() }
        assertEquals("Bluetooth", via)
        assertEquals("k", p.backup.apiKeys.scamalyticsKey)
        rig.scope.cancel()
    }

    @Test
    fun wrongCodeOverBluetoothSendsNothing() = runBlocking {
        val rig = Rig(null)
        val (a, b) = pipes()
        rig.receiver.accept(b)
        val client = PushClient.open(a, "Pixel 8")
        val wrong = if (client.code == "000000") "111111" else "000000"
        assertNotNull(client.send(wrong, payloadJson))
        delay(200)
        assertFalse(rig.got.isCompleted)
        rig.scope.cancel()
    }

    @Test
    fun qrSessionNeedsTheWindowsKey() = runBlocking {
        val w = QrWindow()
        val rig = Rig(w)
        val q = PushQr("iPhone", "ios", w.keys.public, w.secret, emptyList(), ble = true)
        val (a, b) = pipes()
        rig.receiver.accept(b)
        assertNull(PushClient.sendQr(a, q, payloadJson))
        assertEquals("k", withTimeout(5_000) { rig.got.await() }.second.backup.apiKeys.scamalyticsKey)
        // An old QR code (another window's secret) is refused.
        val rig2 = Rig(QrWindow())
        val (a2, b2) = pipes()
        rig2.receiver.accept(b2)
        assertNotNull(PushClient.sendQr(a2, q, payloadJson))
        assertFalse(rig2.got.isCompleted)
        rig.scope.cancel(); rig2.scope.cancel()
    }

    @Test
    fun replayedQrFrameIsRefused() = runBlocking {
        // K5: a captured `qr` frame sent again in the same window is refused.
        val w = QrWindow()
        val rig = Rig(w)
        val q = PushQr("iPhone", "ios", w.keys.public, w.secret, emptyList(), ble = true)
        val (a, b) = pipes()
        val captured = java.io.ByteArrayOutputStream()
        val tee = object : OutputStream() {
            override fun write(x: Int) { captured.write(x); a.output.write(x) }
            override fun write(buf: ByteArray, off: Int, len: Int) { captured.write(buf, off, len); a.output.write(buf, off, len) }
            override fun flush() = a.output.flush()
        }
        rig.receiver.accept(b)
        assertNull(PushClient.sendQr(PipeLink(a.input, tee, "LAN"), q, payloadJson))
        withTimeout(5_000) { rig.got.await() }
        val (a2, b2) = pipes("LAN")
        rig.receiver.accept(b2)
        val reply = withContext(Dispatchers.IO) {
            dev.resproxy.push.Frames.read(a2.input) // hello
            a2.output.write(captured.toByteArray()); a2.output.flush()
            runCatching { dev.resproxy.push.Frames.read(a2.input) }.exceptionOrNull()?.message
        }
        assertEquals("Already received", reply)
        rig.scope.cancel()
    }
}
