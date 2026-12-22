package dev.resproxy

import dev.resproxy.data.AppSettings
import dev.resproxy.data.Chain
import dev.resproxy.data.Hop
import dev.resproxy.data.HopKind
import dev.resproxy.data.Location
import dev.resproxy.data.Provider
import dev.resproxy.data.TunnelMode
import dev.resproxy.data.normalizeChains
import dev.resproxy.data.reconcile
import dev.resproxy.ui.phaseLabel
import dev.resproxy.vpn.LostVpn
import dev.resproxy.vpn.Phase
import dev.resproxy.vpn.RuleRunner
import dev.resproxy.vpn.TailnetUi
import dev.resproxy.vpn.TunnelStatus
import dev.resproxy.vpn.afterRotating
import dev.resproxy.vpn.chainKey
import dev.resproxy.vpn.ipChanged
import dev.resproxy.vpn.ipLookDue
import dev.resproxy.vpn.needsHold
import dev.resproxy.vpn.sameHops
import dev.resproxy.vpn.tunKey
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** The VPN service's decisions (December 2026 bug hunt); what needs Android's VPN itself isn't covered here. */
class ServiceFixesTest {

    private val settings = AppSettings().normalizeChains().let { s0 ->
        s0.copy(
            chains = listOf(
                Chain("plain", "Plain", listOf(Hop.proxy(Provider.IPROYAL))),
                Chain("vpn", "VPN", listOf(Hop.vpn("mullvad:se"), Hop.proxy(Provider.IPROYAL))),
                Chain("exit", "Exit", listOf(Hop.exit("n1", "nas"), Hop.proxy(Provider.IPROYAL))),
            ),
            activeChain = "plain",
        ).reconcile(s0)
    }

    // 1: another chain, VPN or exit node is never just a session switch; another place is.
    @Test fun aChainChangeShowsInTheChainKeyAndAPlaceDoesNot() {
        val built = chainKey(settings, "")
        assertEquals(built, chainKey(settings.copy(location = Location(country = "de")).reconcile(settings), ""))
        assertEquals(built, chainKey(settings.copy(provider = Provider.GEONODE).reconcile(settings), ""))
        for (id in listOf("vpn", "exit")) assertNotEquals(built, chainKey(settings.copy(activeChain = id).reconcile(settings), ""))
        val vpnOn = settings.copy(chainEnabled = true, vpnExit = "mullvad:se").reconcile(settings)
        assertNotEquals(built, chainKey(vpnOn, ""))
        assertNotEquals(chainKey(vpnOn, "config a"), chainKey(vpnOn, "config b"))
    }

    @Test fun tunKeyFollowsWhatTheTunIsBuiltFrom() {
        val built = tunKey(settings, false)
        assertNotEquals(built, tunKey(settings, true))
        assertNotEquals(built, tunKey(settings.copy(bypassLan = !settings.bypassLan), false))
        assertNotEquals(built, tunKey(settings.copy(connection = settings.connection.copy(tunnelMode = TunnelMode.PROXY_ONLY)), false))
        assertEquals(built, tunKey(settings.copy(activeChain = "vpn").reconcile(settings), false))
    }

    @Test fun aBuildMissingAHopIsRefused() {
        assertTrue(sameHops(listOf(HopKind.VPN, HopKind.PROXY), listOf(HopKind.VPN, HopKind.PROXY)))
        assertTrue(sameHops(emptyList(), emptyList()))
        assertFalse(sameHops(listOf(HopKind.VPN, HopKind.PROXY), listOf(HopKind.PROXY)))
        assertFalse(sameHops(listOf(HopKind.VPN), emptyList()))
        assertFalse(sameHops(listOf(HopKind.PROXY), listOf(HopKind.VPN)))
        assertFalse(sameHops(emptyList(), listOf(HopKind.PROXY)))
        // A hop this version doesn't know is never left out silently.
        assertFalse(sameHops(listOf(null, HopKind.PROXY), listOf(HopKind.PROXY)))
        assertFalse(sameHops(listOf(null), emptyList()))
    }

    // 2: "blocked" needs a TUN that blocks.
    @Test fun aFailedConnectHoldsTrafficOnlyWithTheKillSwitch() {
        assertTrue(needsHold(tunHeld = false, blocking = true, direct = false, alive = true))
        assertFalse(needsHold(tunHeld = true, blocking = true, direct = false, alive = true))
        assertFalse(needsHold(tunHeld = false, blocking = false, direct = false, alive = true))
        assertFalse(needsHold(tunHeld = false, blocking = true, direct = true, alive = true))
        assertFalse(needsHold(tunHeld = false, blocking = true, direct = false, alive = false))
    }

    // 3
    @Test fun aMobileIpChangeDoesNotHideAnOutage() {
        assertEquals(Phase.PROXY_DOWN, afterRotating(Phase.PROXY_DOWN))
        assertEquals(Phase.CONNECTED, afterRotating(Phase.CONNECTED))
        assertEquals(Phase.CONNECTED, afterRotating(Phase.ROTATING))
    }

    // 11
    @Test fun homeSaysWhenAppsGoDirect() {
        val down = TunnelStatus(phase = Phase.PROXY_DOWN)
        assertEquals("Proxy down · traffic blocked", phaseLabel(down, TailnetUi()))
        assertEquals("Proxy down · apps go direct", phaseLabel(down.copy(direct = true), TailnetUi()))
    }

    // 6, 9
    @Test fun anIpChangeNeedsTwoLooksThatAgree() {
        assertTrue(ipChanged("1.1.1.1", "2.2.2.2", "2.2.2.2"))
        assertTrue(ipChanged(null, "2.2.2.2", "2.2.2.2"))
        assertFalse(ipChanged("1.1.1.1", "2.2.2.2", "3.3.3.3"))
        assertFalse(ipChanged("1.1.1.1", "2.2.2.2", null))
        assertFalse(ipChanged("1.1.1.1", null, null))
        assertFalse(ipChanged("1.1.1.1", "1.1.1.1", "1.1.1.1"))
    }

    @Test fun theQuietLookOnlyRunsWhileEverythingWorks() {
        assertTrue(ipLookDue(connected = true, checksOn = true, keepsIp = true, checking = false))
        assertFalse(ipLookDue(connected = false, checksOn = true, keepsIp = true, checking = false))
        assertFalse(ipLookDue(connected = true, checksOn = false, keepsIp = true, checking = false))
        assertFalse(ipLookDue(connected = true, checksOn = true, keepsIp = false, checking = false))
        assertFalse(ipLookDue(connected = true, checksOn = true, keepsIp = true, checking = true))
    }

    // 6
    @Test fun aRuleChainNeverChangesAKeptOrTheActivePlacesSession() {
        assertTrue(RuleRunner.mayChangeSession(kept = false, place = "a", activePlace = "b"))
        assertTrue(RuleRunner.mayChangeSession(kept = false, place = "a", activePlace = null))
        assertFalse(RuleRunner.mayChangeSession(kept = false, place = "a", activePlace = "a"))
        assertFalse(RuleRunner.mayChangeSession(kept = true, place = "a", activePlace = "b"))
    }

    // A dead server: two repairs on it, then another one, which gets two builds as well.
    @Test fun aDeadVpnServerIsReplacedAfterTwoRepairs() {
        val v = LostVpn()
        assertEquals(listOf(false, false, true, false, true, false, true), List(7) { v.tryAnother() })
        v.reset() // a fresh handshake
        assertEquals(listOf(false, false, true), List(3) { v.tryAnother() })
    }
}
