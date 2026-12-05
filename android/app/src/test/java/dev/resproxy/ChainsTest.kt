package dev.resproxy

import dev.resproxy.data.AppSettings
import dev.resproxy.data.Chain
import dev.resproxy.data.Hop
import dev.resproxy.data.HopKind
import dev.resproxy.data.Location
import dev.resproxy.data.Provider
import dev.resproxy.data.chain
import dev.resproxy.data.normalizeChains
import dev.resproxy.data.reconcile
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
}
