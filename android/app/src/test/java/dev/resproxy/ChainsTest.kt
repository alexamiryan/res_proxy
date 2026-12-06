package dev.resproxy

import dev.resproxy.data.AppSettings
import dev.resproxy.data.Chain
import dev.resproxy.data.Hop
import dev.resproxy.data.HopKind
import dev.resproxy.data.Location
import dev.resproxy.data.Provider
import dev.resproxy.data.chain
import dev.resproxy.data.ChainDns
import dev.resproxy.data.DnsServer
import dev.resproxy.data.dnsAddresses
import dev.resproxy.data.directLight
import dev.resproxy.data.tailnetOffEverywhere
import dev.resproxy.data.Rule
import dev.resproxy.data.TailnetSettings
import dev.resproxy.data.removeDnsServer
import dev.resproxy.data.normalizeChains
import dev.resproxy.data.reconcile
import dev.resproxy.ui.orderChains
import kotlinx.serialization.json.Json
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ChainsTest {
    private val json = Json { ignoreUnknownKeys = true; encodeDefaults = true }
    private fun decode(s: String) = json.decodeFromString(AppSettings.serializer(), s).normalizeChains()
    private fun kinds(c: Chain) = c.hops.map { it.hopKind }

    @Test fun legacyFieldsBuildOneChain() {
        val s = decode("""{"schema":3,"provider":"GEONODE","location":{"country":"fr"},"chainEnabled":true,"vpnExit":"mullvad:se"}""")
        assertEquals("main", s.activeChain)
        assertEquals(listOf(HopKind.VPN, HopKind.PROXY), kinds(s.chain))
        assertEquals(Provider.GEONODE, s.chain.hops[1].provider)
        assertEquals(listOf(HopKind.PROXY), kinds(decode("""{"chainEnabled":false,"vpnExit":"mullvad:se"}""").chain))
        assertEquals(listOf(HopKind.PROXY), kinds(AppSettings().normalizeChains().chain))
    }

    @Test fun hopsAreValidatedAndUnknownKindsDropped() {
        val s = decode("""{"schema":4,"activeChain":"zzz","chains":[{"id":"a","hops":[{"kind":"PROXY"},{"kind":"VPN"}]},{"id":"b","hops":[{"kind":"WARP"},{"kind":"EXIT","exitNode":"n1"},{"kind":"EXIT"},{"kind":"VPN","vpn":"wg:x"}]}],"badIpAction":"MAYBE"}""")
        assertEquals(listOf(HopKind.PROXY), kinds(s.chains[0]))
        assertEquals(listOf(HopKind.EXIT, HopKind.VPN), kinds(s.chains[1]))
        assertEquals("a", s.activeChain)
        assertEquals("BLOCK", s.badIpAction)
    }

    @Test fun activeChainMirrorsAndLegacyEditsFlowBack() {
        val s0 = AppSettings().normalizeChains()
        val s1 = s0.copy(chains = s0.chains + Chain("x", "Mullvad", listOf(Hop.vpn("mullvad:de"))) + Chain("y", "Geo", listOf(Hop.exit("n1", "nas"), Hop.proxy(Provider.GEONODE, location = Location(country = "am")))), activeChain = "x").reconcile(s0)
        assertTrue(s1.chainEnabled)
        assertEquals("mullvad:de", s1.vpnExit)
        val s2 = s1.copy(activeChain = "y").reconcile(s1)
        assertFalse(s2.chainEnabled)
        assertEquals(Provider.GEONODE, s2.provider)
        assertEquals("am", s2.location.country)
        val s3 = s2.copy(location = Location(country = "us")).reconcile(s2)
        assertEquals("us", s3.chain.hop(HopKind.PROXY)!!.location.country)
        val s4 = s3.copy(chainEnabled = true, vpnExit = "mullvad:se").reconcile(s3)
        assertEquals(listOf(HopKind.EXIT, HopKind.VPN, HopKind.PROXY), kinds(s4.chain))
    }

    @Test fun insertable() {
        val c = Chain(name = "c", hops = listOf(Hop.vpn("x"), Hop.proxy(Provider.IPROYAL)))
        assertEquals(listOf(HopKind.EXIT), c.insertable(0))
        assertEquals(listOf<HopKind>(), c.insertable(2))
        assertEquals(listOf(HopKind.EXIT, HopKind.PROXY), Chain(name = "v", hops = listOf(Hop.vpn("x"))).insertable(1))
    }

    @Test
    fun badIpActionPerChain() {
        val s = decode("""{"schema":4,"badIpAction":"WARN","chains":[{"id":"a","hops":[{"kind":"PROXY"}]},{"id":"b","hops":[{"kind":"PROXY"}],"badIpAction":"BLOCK"},{"id":"c","hops":[{"kind":"VPN","vpn":"wg:x"}],"badIpAction":"BLOCK"}]}""")
        assertEquals(listOf("WARN", "BLOCK", "BLOCK"), s.chains.map { it.badIpAction })
        assertEquals(listOf(true, false, true), s.chains.map { it.warnOnly })
    }

    @Test
    fun dnsServerKinds() {
        assertEquals(DnsServer.Kind.DOH, DnsServer.kind("https://dns.google/dns-query"))
        assertEquals(DnsServer.Kind.DOT, DnsServer.kind("tls://one.one.one.one"))
        assertEquals(DnsServer.Kind.TCP, DnsServer.kind("1.1.1.1"))
        assertEquals(DnsServer.Kind.TCP, DnsServer.kind("9.9.9.9:53"))
        assertEquals(DnsServer.Kind.TCP, DnsServer.kind("[2606:4700::1111]:53"))
        assertEquals(DnsServer.Kind.TCP, DnsServer.kind("2606:4700::1111"))
        assertEquals(null, DnsServer.kind("dns.google"))
        assertEquals(null, DnsServer.kind("300.1.1.1"))
        assertEquals(null, DnsServer.kind("tls://"))
    }

    @Test
    fun dnsAddressesAndRemoval() {
        val a = DnsServer("a", "A", "https://a.example/dns-query")
        val b = DnsServer("b", "B", "tls://b.example")
        var s = AppSettings(
            dnsServers = listOf(a, b), dns = ChainDns("CUSTOM", listOf("b")),
            chains = listOf(
                Chain("c1", "One", listOf(Hop.vpn("wg:x")), dns = ChainDns("CUSTOM", listOf("a", "8.8.8.8", "nonsense"))),
                Chain("c2", "Two", emptyList(), dns = ChainDns("DEFAULT")),
                Chain("c3", "Three", emptyList(), dns = ChainDns("AUTO")),
            ),
        )
        assertEquals(listOf("https://a.example/dns-query", "8.8.8.8"), s.dnsAddresses(s.chains[0]))
        assertEquals(listOf("tls://b.example"), s.dnsAddresses(s.chains[1]))
        assertEquals(emptyList<String>(), s.dnsAddresses(s.chains[2]))
        s = s.removeDnsServer("b")
        assertEquals(ChainDns("AUTO"), s.dns)
        assertEquals(listOf(a), s.dnsServers)
        s = s.removeDnsServer("a")
        assertEquals(listOf("8.8.8.8", "nonsense"), s.chains[0].dns.servers)
    }

    @Test fun orderChainsKeepsUnlistedLast() {
        val a = Chain(name = "A"); val b = Chain(name = "B"); val c = Chain(name = "C")
        val s = AppSettings(chains = listOf(a, b, c), activeChain = b.id)
        val o = s.orderChains(listOf(c.id, a.id))
        assertEquals(listOf("C", "A", "B"), o.chains.map { it.name })
        assertEquals(b.id, o.activeChain)
    }

    @Test fun tailnetDnsMode() {
        val s = AppSettings(dns = ChainDns("TAILNET"), chains = listOf(Chain("a", "A"), Chain("b", "B", dns = ChainDns("TAILNET")),
            Chain("c", "C", dns = ChainDns("AUTO")))).normalizeChains()
        assertEquals("TAILNET", s.dns.mode)
        assertEquals(listOf("tailnet"), s.dnsAddresses(s.chains[0]))
        assertEquals(listOf("tailnet"), s.dnsAddresses(s.chains[1]))
        assertEquals(emptyList<String>(), s.dnsAddresses(s.chains[2]))
        assertEquals("TAILNET", s.chains[1].dns.mode)
    }

    @Test fun directLight() {
        val d = Chain("d", "Direct"); val v = Chain("v", "VPN", hops = listOf(Hop.vpn("mullvad:se")))
        var s = AppSettings(chains = listOf(d, v), activeChain = "d")
        assertTrue(s.directLight) // tailnet off too: the VPN then only checks the IP
        s = s.copy(tailnet = TailnetSettings(enabled = true))
        assertTrue(s.directLight)
        assertFalse(s.copy(activeChain = "v").directLight)
        assertTrue(s.copy(chains = listOf(d.copy(dns = ChainDns("TAILNET")), v)).directLight)
        assertFalse(s.copy(chains = listOf(d.copy(dns = ChainDns("CUSTOM", listOf("1.1.1.1"))), v)).directLight)
        assertFalse(s.copy(rules = listOf(Rule(match = listOf("example.com"), target = Rule.BLOCK))).directLight)
        assertTrue(s.copy(rules = listOf(Rule(enabled = false, match = listOf("example.com")))).directLight)
    }

    @Test fun tailnetPerChain() {
        var s = decode("""{"schema":4,"tailnet":{"enabled":true},"activeChain":"d","chains":[{"id":"d","hops":[]},{"id":"o","hops":[],"tailnet":false},{"id":"e","hops":[{"kind":"EXIT","exitNode":"n1"}],"tailnet":false}]}""")
        assertEquals(listOf(true, false, true), s.chains.map { it.tailnet })
        assertTrue(s.tailnet.enabled)
        var b = s; s = s.copy(activeChain = "o").reconcile(b)
        assertFalse(s.tailnet.enabled)
        b = s; s = s.copy(tailnet = s.tailnet.copy(enabled = true)).reconcile(b)
        assertEquals(listOf(true, true, true), s.chains.map { it.tailnet })
        b = s; s = s.copy(activeChain = "e").reconcile(b)
        b = s; s = s.copy(tailnet = s.tailnet.copy(enabled = false)).reconcile(b)
        assertTrue(s.tailnet.enabled) // the exit node needs it
        b = s; s = s.copy(activeChain = "d", chains = s.chains.map { if (it.id == "d") it.copy(tailnet = false) else it }).reconcile(b)
        assertFalse(s.tailnet.enabled)
        b = s; s = s.copy(rules = listOf(Rule(match = listOf("example.com"), target = "e"))).reconcile(b)
        assertTrue(s.tailnet.enabled) // a site rule's chain needs it
        assertEquals(false, s.chains[0].tailnet)
        b = s; s = s.copy(rules = emptyList()).tailnetOffEverywhere().reconcile(b)
        assertEquals(listOf(false, false, true), s.chains.map { it.tailnet })
        assertFalse(s.tailnet.enabled)
    }
}
