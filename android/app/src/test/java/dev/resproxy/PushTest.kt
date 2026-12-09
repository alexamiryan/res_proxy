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
import java.io.File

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
}

class PushLanTest {
    private fun runPush(typed: (String) -> String): Pair<String?, List<PushPayload>> = kotlinx.coroutines.runBlocking {
        val got = java.util.concurrent.CopyOnWriteArrayList<PushPayload>()
        val codes = java.util.concurrent.LinkedBlockingQueue<String>()
        val scope = kotlinx.coroutines.CoroutineScope(kotlinx.coroutines.Dispatchers.IO)
        val server = dev.resproxy.push.PushLanServer(scope, { "Tablet" }, { it?.let { l -> codes.add(l.code) } }, { _, p -> got.add(p) })
        val port = server.start()
        try {
            val client = dev.resproxy.push.PushLanClient.open(java.net.InetAddress.getLoopbackAddress(), port, "Phone")
            assertEquals("Tablet", client.receiverName)
            val shown = codes.poll(5, java.util.concurrent.TimeUnit.SECONDS)
            assertEquals(client.code, shown)
            val p = PushPayload(from = "Phone", parts = listOf("REPUTATION"), backup = BackupPayload(apiKeys = ApiKeys(scamalyticsKey = "k")))
            val err = client.send(typed(shown!!), p.encode())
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
        val (err, got) = runPush { it }
        assertEquals(null, err)
        assertEquals("k", got.single().backup.apiKeys.scamalyticsKey)
    }

    @Test
    fun stopsAfterTooManyGuesses() = kotlinx.coroutines.runBlocking {
        val scope = kotlinx.coroutines.CoroutineScope(kotlinx.coroutines.Dispatchers.IO)
        val tooMany = java.util.concurrent.CountDownLatch(1)
        val server = dev.resproxy.push.PushLanServer(scope, { "Tablet" }, {}, { _, _ -> }) { tooMany.countDown() }
        val port = server.start()
        try {
            repeat(dev.resproxy.push.PushLanServer.MAX_FAILED) {
                val client = dev.resproxy.push.PushLanClient.open(java.net.InetAddress.getLoopbackAddress(), port, "Guesser")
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
    fun wrongCodeSendsNothing() {
        val (err, got) = runPush { c -> ((c.toInt() + 1) % 1_000_000).toString().padStart(6, '0') }
        assertTrue(err != null)
        Thread.sleep(200)
        assertTrue(got.isEmpty())
    }
}
