package dev.resproxy

import dev.resproxy.data.AppSettings
import dev.resproxy.data.Chain
import dev.resproxy.data.Hop
import dev.resproxy.data.Location
import dev.resproxy.data.Provider
import dev.resproxy.data.ProxyType
import dev.resproxy.data.SavedSession
import dev.resproxy.data.chain
import dev.resproxy.data.reconcile
import dev.resproxy.ui.addChain
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

/** Reliability review of 9881a9d (docs/reliability-review-9881a9d.md): sessions per place, Duplicate. */
class ReliabilityFixesTest {
    private val us = "IPROYAL|us||"
    private val de = "IPROYAL|de||"

    /** Two residential chains in different places, A active. */
    private fun twoPlaces(): AppSettings = AppSettings().let { s ->
        s.copy(chains = listOf(
            Chain("a", "A", listOf(Hop.proxy(Provider.IPROYAL, location = Location(country = "us")))),
            Chain("b", "B", listOf(Hop.proxy(Provider.IPROYAL, location = Location(country = "de")))),
        ), activeChain = "a").reconcile(s)
    }

    private fun AppSettings.switchTo(id: String) = copy(activeChain = id).reconcile(this)

    /** R1: a chain switch never carries the old place's session id to the new place. */
    @Test fun chainSwitchRestoresThePlacesSession() {
        val a = twoPlaces().withSession("sessA")
        assertEquals(us, a.sessionKey)
        // B has no session yet: none (the tunnel makes one), not A's.
        var b = a.switchTo("b")
        assertEquals(de, b.sessionKey)
        assertEquals("", b.sessionId)
        b = b.withSession("sessB")
        assertEquals("sessB", b.sessions[de]?.id)
        assertEquals("A's session is still remembered for A", "sessA", b.sessions[us]?.id)
        val back = b.switchTo("a")
        assertEquals("sessA", back.sessionId)
        assertEquals("sessB", back.switchTo("b").sessionId)
        // An expired session for the new place isn't used.
        val old = back.copy(sessions = back.sessions + (de to SavedSession("stale", 0, 1)))
        assertEquals("", old.switchTo("b").sessionId)
    }

    /** R1: a save that doesn't change the place keeps the session (also one just made by New IP). */
    @Test fun samePlaceSaveKeepsTheSession() {
        val a = twoPlaces().withSession("sessA")
        assertEquals("sessA", a.copy(recheckOnConnect = !a.recheckOnConnect).reconcile(a).sessionId)
        assertEquals("fresh", a.withSession("fresh").reconcile(a).sessionId)
        // An ISP chain and back: the residential place's session returns.
        val s = a.copy(chains = a.chains + Chain("i", "ISP", listOf(Hop.proxy(Provider.IPROYAL, ProxyType.ISP, proxyId = "p1")))).reconcile(a)
        assertEquals("sessA", s.switchTo("i").switchTo("a").sessionId)
    }

    /** R2: sessions for several rule-chain places are made in one go; none replaces the active one or another's. */
    @Test fun placeSessionsKeepEveryPlace() {
        val s = twoPlaces().withSession("sessA", now = 1_000)
        var made = 0
        val (next, ids) = s.withPlaceSessions(mapOf(de to 60, "GEONODE|fr||" to 60), now = 1_000) { "new${++made}" }
        assertEquals(2, made)
        assertEquals(2, ids.values.toSet().size)
        assertEquals("sessA", next.sessionId)
        assertEquals("sessA", next.sessions[us]?.id)
        assertEquals(ids[de], next.sessions[de]?.id)
        assertEquals(ids["GEONODE|fr||"], next.sessions["GEONODE|fr||"]?.id)
        // Again: the same ids, nothing made, the very same settings (nothing to save).
        val (same, again) = next.withPlaceSessions(mapOf(de to 60, "GEONODE|fr||" to 60), now = 2_000) { "x${++made}" }
        assertEquals(ids, again)
        assertEquals(2, made)
        assertSame(next, same)
        // An expired place gets a new one.
        val (_, later) = next.withPlaceSessions(mapOf(de to 60), now = 1_000 + 61 * 60_000L) { "renewed" }
        assertEquals("renewed", later[de])
    }

    /** R6: a duplicate keeps its source's own tailnet setting, whatever the global mirror says. */
    @Test fun duplicateKeepsTheTailnetSetting() {
        val base = twoPlaces()
        val s = base.copy(chains = listOf(base.chains[0].copy(tailnet = true), base.chains[1].copy(tailnet = false))).reconcile(base)
        assertTrue("the active chain's", s.tailnet.enabled)
        val d = s.addChain("b").reconcile(s)
        assertEquals("B copy", d.chain.name)
        assertEquals(false, d.chain.tailnet)
        assertFalse(d.chain.usesTailnet)
        assertFalse(d.tailnet.enabled)
        // A copy of an exit-node chain still has the tailnet on.
        val e = d.copy(chains = d.chains + Chain("e", "Exit", listOf(Hop.exit("n1", "nas")), tailnet = false)).reconcile(d)
        assertTrue(e.addChain("e").reconcile(e).chain.usesTailnet)
    }
}
