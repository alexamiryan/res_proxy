package dev.resproxy.vpn

import android.content.Context
import android.content.Intent
import androidx.core.content.ContextCompat
import dev.resproxy.reputation.ReputationReport
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update

/** [TAILNET_ONLY]: the proxy is off, the service runs only the tailnet (a VPN carrying tailnet addresses only). */
enum class Phase { DISCONNECTED, CONNECTING, CONNECTED, ROTATING, PROXY_DOWN, ERROR, TAILNET_ONLY, PAUSED }

data class TunnelStatus(
    val phase: Phase = Phase.DISCONNECTED,
    val profileId: String? = null,
    val profileName: String? = null,
    val sessionId: String? = null,
    val exitIp: String? = null,
    val latencyMs: Long? = null,
    val report: ReputationReport? = null,
    val checking: Boolean = false,
    val rotationAttempt: Int = 0,
    val message: String? = null,
    val downBps: Long = 0,
    val upBps: Long = 0,
    val sessionDown: Long = 0,
    val sessionUp: Long = 0,
    val connectedAt: Long = 0,
    /** Name of the WireGuard VPN the proxy connection is chained through, if any. */
    val chainName: String? = null,
    /** Round trip to the VPN server (in-tunnel ping), when chaining. */
    val vpnPingMs: Long? = null,
    /** Round trip to the proxy gateway (through the VPN when chaining). */
    val proxyPingMs: Long? = null,
    /** Times the connection was found not to be working and was rebuilt automatically. */
    val repairs: Int = 0,
    /** The tailnet exit node the chain starts with (its name), if any. */
    val exitName: String? = null,
    /** Warn only: traffic goes although the exit IP didn't pass (what's wrong with it). */
    val ipWarning: String? = null,
    /** Paused (phase PAUSED): when the proxy comes back on by itself (epoch ms). */
    val pausedUntil: Long? = null,
    /** Site rules' other chains (null = none). */
    val ruleChains: List<RuleChainStatus>? = null,
    /** Apps' traffic is held back: the exit IP hasn't passed the reputation check (yet). */
    val trafficBlocked: Boolean = true,
    /** PROXY_DOWN with the kill switch off: no TUN is held, apps go out with the phone's own IP while it retries. */
    val direct: Boolean = false,
    /**
     * CONNECTED as the light Direct VPN (`AppSettings.directLight`): only the tailnet goes through it, apps use the phone's
     * own network and IP (checked, warn only). No gate, health loop or traffic counters.
     */
    val light: Boolean = false,
) {
    /** The proxy tunnel runs (connecting, up or retrying). Not while only the tailnet runs. */
    val isActive get() = phase != Phase.DISCONNECTED && phase != Phase.ERROR && phase != Phase.TAILNET_ONLY && phase != Phase.PAUSED
}

/** Process-wide tunnel status, written by [ProxyVpnService] and observed by UI / tile. */
object TunnelState {
    private val _status = MutableStateFlow(TunnelStatus())
    val status: StateFlow<TunnelStatus> = _status.asStateFlow()

    internal fun update(block: (TunnelStatus) -> TunnelStatus) = _status.update(block)
}

/** Commands to the service. Callers must have VPN consent (`VpnService.prepare() == null`) before [connect]. */
object TunnelController {
    fun connect(ctx: Context) = send(ctx, ProxyVpnService.ACTION_CONNECT)

    /** Starts whatever the user has on (the proxy, or only the tailnet) if it isn't running. */
    fun resume(ctx: Context) = send(ctx, ProxyVpnService.ACTION_RESUME)

    fun disconnect(ctx: Context) {
        val s = TunnelState.status.value
        if (s.isActive || s.phase == Phase.PAUSED) send(ctx, ProxyVpnService.ACTION_DISCONNECT)
    }

    /** Proxy off for [minutes], traffic direct; only while it runs. */
    fun pause(ctx: Context, minutes: Int) {
        if (TunnelState.status.value.isActive) send(ctx, ProxyVpnService.ACTION_PAUSE) { putExtra(ProxyVpnService.EXTRA_MINUTES, minutes) }
    }

    /** Ends a pause now. */
    fun unpause(ctx: Context) {
        if (TunnelState.status.value.phase == Phase.PAUSED) send(ctx, ProxyVpnService.ACTION_UNPAUSE)
    }

    fun rotate(ctx: Context) = send(ctx, ProxyVpnService.ACTION_ROTATE)
    fun recheck(ctx: Context) = send(ctx, ProxyVpnService.ACTION_RECHECK)

    /** Rebuilds the whole tunnel (TUN, engine, relay, chain, checks) without letting traffic out unchecked. */
    fun restart(ctx: Context) {
        if (TunnelState.status.value.isActive) send(ctx, ProxyVpnService.ACTION_RESTART)
    }

    /** Re-targets a running tunnel to the location now in settings; no-op when disconnected. */
    fun applyLocation(ctx: Context) {
        if (TunnelState.status.value.isActive) send(ctx, ProxyVpnService.ACTION_APPLY_LOCATION)
    }

    private fun send(ctx: Context, action: String, extras: Intent.() -> Unit = {}) {
        val i = Intent(ctx, ProxyVpnService::class.java).setAction(action).apply(extras)
        ContextCompat.startForegroundService(ctx, i)
    }
}
