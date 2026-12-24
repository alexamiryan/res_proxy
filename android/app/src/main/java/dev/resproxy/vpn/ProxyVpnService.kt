package dev.resproxy.vpn

import android.app.Notification
import android.content.BroadcastReceiver
import android.content.Context
import android.content.IntentFilter
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.ProxyInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import dev.resproxy.App
import dev.resproxy.MainActivity
import dev.resproxy.R
import dev.resproxy.data.AppSettings
import dev.resproxy.data.DiagLog
import dev.resproxy.data.directLight
import dev.resproxy.data.DNS_TAILNET
import dev.resproxy.data.HopKind
import dev.resproxy.data.chain
import dev.resproxy.data.dnsAddresses
import dev.resproxy.data.rulePlan
import dev.resproxy.data.Profile
import dev.resproxy.data.Provider
import dev.resproxy.data.ProxyType
import dev.resproxy.data.StaticProxy
import dev.resproxy.provider.Providers
import dev.resproxy.data.SplitMode
import dev.resproxy.data.TunnelMode
import dev.resproxy.data.Verdict
import dev.resproxy.data.VpnExit
import dev.resproxy.net.LocalHttpProxy
import dev.resproxy.net.LocalLogin
import dev.resproxy.net.LocalSocksServer
import dev.resproxy.net.ProxyAuthException
import dev.resproxy.net.ProxyProbe
import dev.resproxy.net.EngineStall
import dev.resproxy.net.RelayHealth
import dev.resproxy.net.SystemDns
import dev.resproxy.net.Tailnet
import dev.resproxy.net.TailnetDns
import dev.resproxy.net.exitNodeDead
import dev.resproxy.net.TrafficGate
import dev.resproxy.net.Upstream
import dev.resproxy.net.ChainEngine
import dev.resproxy.net.Resolver
import dev.resproxy.net.WireGuardConfig
import dev.resproxy.provider.Presets
import dev.resproxy.ui.formatBytes
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.FlowPreview
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.debounce
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.drop
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.io.File
import java.io.IOException
import java.net.UnknownHostException

/**
 * Owns the TUN interface and the upstream plumbing:
 * apps → TUN → hev-socks5-tunnel → [LocalSocksServer] relay → [ChainEngine] (Go: [WireGuard →] SOCKS5 / HTTP proxy).
 *
 * The TUN is established before anything touches the network and stays up across rotations,
 * location changes, settings changes, repairs and outages, so with the kill switch on traffic is
 * held/dropped, never sent direct.
 */
class ProxyVpnService : VpnService() {

    private val container by lazy { (application as App).container }
    /**
     * A bug in any background job must never kill the process: that drops the VPN with nobody left to bring
     * it back. Log it and reconnect instead.
     */
    private val crashHandler = CoroutineExceptionHandler { _, e ->
        DiagLog.log("background job failed, reconnecting", e)
        scope.launch {
            delay(3000)
            if (container.settings.current().wasConnected) connect("after an error")
        }
    }
    private val scope: CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.IO + crashHandler)
    private val lock = Mutex()

    @Volatile private var tun: ParcelFileDescriptor? = null
    /** The chain's front as the relays use it: a new object per build, null while there is none (or it is being rebuilt). */
    @Volatile private var upstream: Upstream? = null
    /** Local proxy for the app's own checks: never gated. */
    @Volatile private var httpProxy: LocalHttpProxy? = null
    /** Proxy-only mode: the system HTTP proxy apps use (gated). */
    private var systemProxy: LocalHttpProxy? = null
    private var socksBridge: LocalSocksServer? = null
    @Volatile private var hevRunning = false
    /** Bumped by every [teardown]: a health loop or repair of an earlier connection mustn't report on this one (S1). */
    @Volatile private var connGen = 0
    @Volatile private var profile: Profile? = null
    /** Set when the upstream proxy is reached through a WireGuard VPN. */
    @Volatile private var chainConfig: WireGuardConfig? = null
    @Volatile private var workers: List<Job> = emptyList()
    @Volatile private var checkJob: Job? = null
    /** The quiet look at the exit IP while everything works ([startIpLook]), and when it was last looked at. */
    private var ipLook: Job? = null
    @Volatile private var lastIpLookAt = 0L

    @Volatile private var killSwitch = true
    /** Set by Home's restart: until a new exit IP passed its check, failures block traffic as with the kill switch on. */
    @Volatile private var restartHold = false
    /** Kill switch on, or a user restart still in progress (never unblocks traffic, whatever the setting). */
    private fun blocking() = killSwitch || restartHold
    /** The user turned the tunnel on and hasn't turned it off (`wasConnected`): keep it running. */
    @Volatile private var wantConnected = false
    /** The tailnet runs (the active chain has it on, or a site rule's chain): `tailnet.enabled`. */
    @Volatile private var tailnetOn = false
    /** The next connect is the user turning the proxy on (it was off): with no account it goes back off. */
    @Volatile private var proxyJustTurnedOn = false
    /** What runs is the tailnet-only VPN (proxy off): only tailnet addresses in the TUN, no proxy. */
    private var tailnetOnly = false
    /** The light Direct VPN runs (the tailnet-only VPN for a Direct chain, `tailnetOnly` too) for this chain. */
    @Volatile private var light = false
    private var lightChain = ""
    /** The IP last notified as bad (once per IP). */
    private var lightWarnedIp: String? = null
    /** Tailnet subnet routes the current TUN carries, and whether it needs them (tailnet-only, or LAN bypass). */
    private var tunRoutes: Set<String> = emptySet()
    private var tunRoutesMatter = false
    private val tailnetDns by lazy {
        TailnetDns(Tailnet::lookup) { q -> (if (lightTailnetDns) Tailnet.dnsQuery(q) else null) ?: SystemDns.query(this, q) }
    }
    /** Light Direct with DNS "tailnet": names go to the tailnet's nameservers (e.g. NextDNS), not the network's. */
    @Volatile private var lightTailnetDns = false
    /** Disconnect / revoke in progress: don't restart. */
    @Volatile private var userStopped = false
    private var reconnectFailures = 0
    @Volatile private var nextAttemptAt = 0L
    /** Set by [kick]: the health loop probes right away. */
    @Volatile private var kicked = false
    private var unlockReceiver: BroadcastReceiver? = null
    private var lastStartAt = NEVER
    @Volatile private var bypassLan = true
    /** The selected proxy type is in keepIp (read by the notification). */
    @Volatile private var ipLocked = false
    /** Open only while the current exit IP passed the reputation check: apps never use an unchecked or bad IP. */
    private val gate = TrafficGate()
    /** Exit IP that passed the check and that the gate was opened for. */
    @Volatile private var cleanIp: String? = null
    /** Blocked with no clean IP found (bad IP, rotations used up): wait for "New IP" instead of re-checking. */
    @Volatile private var waitingForUser = false
    private var lastCheckKick = 0L
    private val relayHealth = RelayHealth()
    /** Tailnet bytes through the relays (apps' upload / download): not proxy traffic, kept out of the usage. */
    private val tailnetUp = java.util.concurrent.atomic.AtomicLong()
    private val tailnetDown = java.util.concurrent.atomic.AtomicLong()
    /** Site rules: other chains, DIRECT / BLOCK (their traffic is counted apart, like the tailnet's). */
    private val rules by lazy { RuleRunner(container, scope) }
    /** EWMA of proxy handshake round trips (ms). */
    @Volatile private var proxyRtt: Double? = null
    /** Elapsed time of the last build with a VPN hop (also tells one build from the next). */
    private var chainStartedAt = 0L
    private var lastRepairAt = NEVER
    private val lostVpn = LostVpn()
    private var failedRepairs = 0
    private var netCallback: ConnectivityManager.NetworkCallback? = null

    @Volatile private var builtWith: TunnelKeys? = null
    /** Bumped to end a wait for an exit node that holds [lock], when something else needs it (Disconnect, a reconnect). */
    @Volatile private var waitSeq = 0
    private fun interruptWaits() { waitSeq++ }
    /** The connect going on isn't meant to capture traffic (light Direct, a pause, off): its failure blocks nothing. */
    @Volatile private var directAttempt = false

    private val configFile by lazy { File(filesDir, "hev.yml") }

    override fun onCreate() {
        super.onCreate()
        alive = true
        log("service created")
        scope.launch {
            container.settings.settings.collect {
                killSwitch = it.killSwitch; bypassLan = it.bypassLan; ipLocked = it.ipLocked; wantConnected = it.wasConnected; tailnetOn = it.tailnet.enabled
            }
        }
        // The tailnet is per chain and runs only while ResProxy is on (the node follows `tailnet.enabled` by itself).
        // Paused or light Direct: the tailnet's routes and DNS come or go with the VPN.
        scope.launch {
            container.settings.settings.map { it.tailnet.enabled }.distinctUntilChanged().drop(1).collect {
                if (container.settings.current().wasConnected && (paused || light)) connect("tailnet turned ${if (it) "on" else "off"}")
            }
        }
        scope.launch {
            // Accounts or VPN secrets that can't be read right now throw: watch again, or later changes would never apply.
            while (true) {
                try {
                    watchSettings()
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    log("settings watcher", e)
                }
                delay(WATCH_RETRY_MS)
            }
        }
        scope.launch { watchApiKeys() }
        scope.launch { supervise() }
        // The tailnet node lives as long as the service (while the tailnet is on), independent of reconnects and modes.
        container.tailnet.bind(scope)
        // New subnet routes need them in the TUN (LAN bypass keeps private ranges out; the tailnet-only VPN carries only
        // tailnet ranges): rebuild. Routes that went away stay until the next rebuild (their addresses are refused).
        scope.launch {
            @OptIn(kotlinx.coroutines.FlowPreview::class)
            container.tailnet.routes.debounce(3_000).collect { r ->
                if (tun != null && tunRoutesMatter && !tunRoutes.containsAll(r)) {
                    log("tailnet subnet routes changed (${r.joinToString(", ")}): rebuilding the VPN")
                    reconnectAsync("tailnet routes changed")
                }
            }
        }
        // Every phase change and its reason goes to the diagnostics log.
        scope.launch {
            TunnelState.status.map { it.phase to it.message }.distinctUntilChanged().collect { (phase, msg) ->
                DiagLog.log("status: $phase" + (msg?.let { " — $it" } ?: ""))
                // Not once stopping: posted after stopForeground, it would stay behind with nothing running.
                if (!userStopped && phase != Phase.DISCONNECTED && phase != Phase.ERROR) {
                    getSystemService(NotificationManager::class.java).notify(NOTIFICATION_ID, buildNotification())
                }
            }
        }
        // Unlocking the phone: retry right away instead of waiting for the next backoff step.
        val unlock = object : BroadcastReceiver() {
            override fun onReceive(c: Context, i: Intent) { kick("phone unlocked") }
        }
        runCatching { ContextCompat.registerReceiver(this, unlock, IntentFilter(Intent.ACTION_USER_PRESENT), ContextCompat.RECEIVER_NOT_EXPORTED) }
            .onSuccess { unlockReceiver = unlock }
        KeepAliveJob.schedule(this)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        goForeground(buildNotification())
        val active = TunnelState.status.value.isActive
        log("start command: ${intent?.action ?: "sticky restart"}")
        // A command for a tunnel that isn't running: stop again, unless the tunnel should be on (the supervisor
        // brings it back; stopping here would destroy the service mid-reconnect).
        fun idle() { if (!wanted()) stopService() }
        when (intent?.action) {
            // ResProxy goes off: everything, the tailnet included.
            ACTION_DISCONNECT -> {
                // Set here, not in the job: a Connect right after this one clears it again, whichever job runs first.
                userStopped = true
                wantConnected = false
                scope.launch {
                    Pause.clear(this@ProxyVpnService)
                    // Off even if that can't be saved (disk full).
                    runCatching { container.settings.update { if (userStopped) it.copy(wasConnected = false) else it } }
                        .onFailure { log("couldn't save that ResProxy is off", it) }
                    log("disconnected by the user")
                    stopEverything()
                }
            }
            // The UI asks twice before sending this when the IP is kept (keepIp); the notification then opens the app.
            ACTION_TAILNET_OFF -> scope.launch { container.settings.update { it.copy(tailnet = it.tailnet.copy(enabled = false)) } }
            ACTION_ROTATE -> if (!active || light) idle() else scope.launch {
                if (newIp()) launchCheck(force = true)
            }
            // Provider / location change: reuse that place's remembered session (same IP) if it's still alive.
            ACTION_APPLY_LOCATION -> if (!active || light) idle() else scope.launch {
                switchSession(container.settings.current().sessionId.ifEmpty { Presets.newSessionId() })
                launchCheck(force = false)
            }
            // Home's restart button: everything is rebuilt (TUN, tunnel engine, relay, chain, checks) the way a
            // reconnect does it: the old TUN stays until the new one is up and the gate stays closed until the new
            // exit IP passed, so nothing goes out unchecked or direct, even with the kill switch off (`restartHold`).
            ACTION_RESTART -> if (!active || paused) idle() else scope.launch {
                log("restart: user")
                restartHold = true
                connect("restarted by the user")
            }
            ACTION_RECHECK -> if (!active) idle() else if (light) launchLightCheck(force = true) else launchCheck(force = true)
            // Only a running proxy pauses; Connect, Resume (notification) and Disconnect end it.
            ACTION_PAUSE -> if (!active) idle() else scope.launch {
                val until = Pause.start(this@ProxyVpnService, intent.getIntExtra(EXTRA_MINUTES, 15))
                log("paused until ${java.text.DateFormat.getTimeInstance().format(java.util.Date(until))}")
                connect("paused")
            }
            // Running and paused: connect if the time is up. Not running (the process died): start as usual, which
            // connects (the pause is over) or re-enters a pause that is still on.
            ACTION_PAUSE_OVER -> if (!paused) start(intent) else scope.launch {
                if (paused && Pause.finish(this@ProxyVpnService)) {
                    log("pause over (alarm)")
                    connect("pause ended")
                }
            }
            ACTION_UNPAUSE -> scope.launch {
                Pause.clear(this@ProxyVpnService)
                if (paused) connect("pause ended by the user")
            }
            // ACTION_RESUME (keep-alive, the Tailnet page): whatever the user has on, only if nothing runs yet. Toggling
            // the tailnet with the proxy up must not reconnect the proxy.
            ACTION_RESUME -> if (active || tailnetOnly || paused || lock.isLocked) log("resume: already running") else start(intent)
            // ACTION_CONNECT turns the proxy on. Always-on starts (SERVICE_INTERFACE) and sticky restarts (null intent)
            // bring back whatever the user has on; Always-on turns the proxy on when nothing is.
            else -> start(intent)
        }
        return START_STICKY
    }

    private fun start(intent: Intent?) {
        userStopped = false
        val connectProxy = intent?.action == ACTION_CONNECT
        if (connectProxy) Pause.clear(this)
        // Always-on, the update receiver and the watchdog can all start us at once: connect once. Turning the proxy on
        // while only the tailnet runs is never a duplicate.
        val now = SystemClock.elapsedRealtime()
        if (now - lastStartAt < 5_000 && !(connectProxy && (!wantConnected || paused))) return log("duplicate start ignored")
        lastStartAt = now
        scope.launch {
            val s = container.settings.current()
            if (connectProxy || (intent?.action == SERVICE_INTERFACE && !s.wasConnected)) {
                proxyJustTurnedOn = !s.wasConnected
                wantConnected = true
                container.settings.update { it.copy(wasConnected = true) }
            }
            connect(intent?.action?.substringAfterLast('.') ?: "sticky restart")
        }
    }

    /**
     * Android took the VPN away. If our VPN consent is gone (another VPN app connected, or the user disconnected or
     * forgot the VPN in system settings), stop for good. Otherwise it was the system (e.g. a network stack restart):
     * reconnect.
     */
    override fun onRevoke() {
        scope.launch {
            val consent = VpnService.prepare(this@ProxyVpnService) == null
            log("VPN revoked by Android (permission ${if (consent) "still granted, reconnecting" else "gone, stopping"})")
            interruptWaits()
            lock.withLock { teardown() }
            if (consent) {
                if (wantConnected) TunnelState.update {
                    it.copy(phase = Phase.PROXY_DOWN, direct = true, trafficBlocked = false, message = "Android stopped the VPN — reconnecting")
                }
                kick("revoked")
            } else {
                userStopped = true
                wantConnected = false
                container.settings.update { it.copy(wasConnected = false) }
                TunnelState.update { TunnelStatus(phase = Phase.ERROR, message = "Another VPN took over, or the VPN was turned off in Android settings") }
                stopService()
            }
        }
    }

    override fun onDestroy() {
        val restart = wanted() && !userStopped
        log("service destroyed" + if (restart) " while it should be on — restarting soon" else "")
        if (restart) KeepAliveJob.scheduleSoon(this) else DeadManAlarm.disarm(this)
        unlockReceiver?.let { runCatching { unregisterReceiver(it) } }
        unlockReceiver = null
        teardown()
        container.tailnet.unbindNow()
        scope.cancel()
        alive = false
        super.onDestroy()
    }

    private fun log(message: String, e: Throwable? = null) = DiagLog.log(message, e)

    /** The service should run: the proxy is on, or the tailnet is (then as the tailnet-only VPN). */
    private fun wanted() = wantConnected

    /**
     * Neither proxy nor tailnet is wanted any more: stop for good. Not when Connect came in meanwhile ([start] clears
     * [userStopped]): stopping then would take the new tunnel down with the old one.
     */
    private suspend fun stopEverything() {
        if (!userStopped) return
        restartHold = false
        DeadManAlarm.disarm(this)
        interruptWaits()
        lock.withLock {
            if (!userStopped) return
            teardown()
            container.tailnet.useExit("")
        }
        if (userStopped) stopService()
    }

    /** Retry now: reset the reconnect backoff and make the health loop probe on its next tick. */
    private fun kick(why: String) {
        if (!wanted()) return
        log("kick: $why")
        nextAttemptAt = 0
        kicked = true
    }

    /**
     * The one place that guarantees "on stays on": whenever the user wants the tunnel and nothing is running it
     * (a failed or aborted connect, a teardown, a bug), connect again with backoff. A tunnel that is up but can't
     * reach the proxy (PROXY_DOWN with workers running) is left to the health loop.
     */
    private suspend fun supervise() {
        while (scope.isActive) {
            delay(SUPERVISE_TICK_MS)
            if (wanted() && !userStopped) DeadManAlarm.arm(this) else DeadManAlarm.disarm(this)
            val plumbingUp = (profile != null || tailnetOnly || paused) && workers.isNotEmpty() && workers.all { it.isActive }
            if (plumbingUp) {
                if (TunnelState.status.value.phase == Phase.CONNECTED) reconnectFailures = 0
                continue
            }
            val now = SystemClock.elapsedRealtime()
            if (!KeepAlive.shouldReconnect(wanted() && !userStopped, plumbingUp, lock.isLocked, now, nextAttemptAt)) continue
            reconnectFailures++
            nextAttemptAt = now + KeepAlive.backoffMs(reconnectFailures)
            connect("keep-alive: tunnel wasn't running, attempt $reconnectFailures")
        }
    }

    // region lifecycle

    private suspend fun keys(s0: AppSettings? = null): TunnelKeys {
        val s = s0 ?: container.settings.current()
        val cs = s.connection
        val acc = container.accounts.get(s.provider)
        val vpn = if (!s.chainEnabled) "" else when (val e = VpnExit.parse(s.vpnExit)) {
            is VpnExit.Imported -> container.vpn.profiles().firstOrNull { it.id == e.id }?.config.orEmpty().hashCode().toString()
            is VpnExit.Mullvad -> e.code + "/" + (container.vpn.mullvad()?.number ?: "")
            null -> ""
        }
        return TunnelKeys(
            tun = tunKey(s, lockdown()),
            chain = chainKey(s, vpn),
            upstream = listOf(
                s.provider, cs.protocol, cs.sticky, cs.lifetimeMinutes, cs.gateways, acc?.username, acc?.password, s.proxyType,
                // The residential place: a pushed or edited chain can change only that (the pickers apply it through
                // switchSession, which stores the new keys, so one change is one update).
                if (s.chain.hop(HopKind.PROXY) != null && s.proxyType == ProxyType.RESIDENTIAL) s.sessionKey else "",
                // Endpoint only: the regular balance refresh updates names and expiry dates.
                s.selectedProxy(acc)?.let { listOf(it.id, it.host, it.httpPort, it.socksPort, it.username, it.password) },
            ).toString(),
            // Block / Warn only, and what decides a verdict: a change re-checks the current IP (J4).
            check = listOf(s.chain.warnOnly, s.recheckOnConnect, s.rotateThreshold).toString(),
        )
    }

    /** Applies settings changes to a running tunnel (debounced, so typing in a field rebuilds once). */
    @OptIn(FlowPreview::class)
    private suspend fun watchSettings() {
        combine(container.settings.settings, container.accounts.accounts, container.vpn.profiles, container.vpn.mullvad) { _, _, _, _ -> }
            .debounce(1500)
            .collect {
                val s = container.settings.current()
                if (light) {
                    lightTailnetDns = s.dnsAddresses(s.chain) == listOf(DNS_TAILNET)
                    // Another chain, a hop, a rule, a chain DNS or the tailnet off: the full VPN (or another light one).
                    if (!s.directLight || s.activeChain != lightChain || lockdown()) connect("leaving the light Direct VPN")
                    return@collect
                }
                if (TunnelState.status.value.isActive && s.directLight && !lockdown()) {
                    connect("the chain now runs as the light Direct VPN")
                    return@collect
                }
                val built = builtWith ?: return@collect
                if (!TunnelState.status.value.isActive) return@collect
                if (!tailnetOnly && profile != null) runCatching { rules.apply() }.onFailure { log("rules", it) }
                val now = keys()
                when {
                    now.tun != built.tun -> {
                        log("routing settings changed, reconnecting")
                        connect("routing settings changed")
                    }
                    now.chain != built.chain || now.upstream != built.upstream -> {
                        log("connection settings changed, rebuilding upstream")
                        interruptWaits() // a repair waiting for the old chain's exit node
                        if (lock.withLock { applyChain() }) launchCheck(force = false)
                    }
                    now.check != built.check -> {
                        // Block / Warn only changed: the current IP's verdict decides again.
                        lock.withLock {
                            builtWith = builtWith?.copy(check = now.check)
                            warnOnly = s.chain.warnOnly
                        }
                        log("IP check settings changed, re-checking")
                        launchCheck(force = false)
                    }
                }
            }
    }

    /**
     * Under [lock]: builds the chain and upstream the settings have now, with the place's remembered session. The keys are
     * read first, so a change made while this runs still differs from them and is applied next. The TUN stays as it is,
     * and so does its key. False: nothing to do (a switch that was under way built it already).
     */
    private suspend fun applyChain(): Boolean {
        val built = builtWith ?: return false
        if (profile == null) return false
        val now = keys()
        if (now.chain == built.chain && now.upstream == built.upstream) return false
        builtWith = now.copy(tun = built.tun)
        lostVpn.reset()
        blockTraffic()
        TunnelState.update { it.copy(phase = Phase.CONNECTING, exitIp = null, report = null, message = "Applying new settings…") }
        if (reloadChain() && rebuild()) TunnelState.update { it.copy(phase = Phase.CONNECTED, message = null) }
        return true
    }

    /** New or removed API keys change which sources a report has: re-check the current IP right away. */
    @OptIn(FlowPreview::class)
    private suspend fun watchApiKeys() {
        container.settings.apiKeys.distinctUntilChanged().drop(1).debounce(1000).collect {
            container.reputation.clearCache()
            val st = TunnelState.status.value
            if (light) return@collect launchLightCheck(force = true)
            if (st.phase == Phase.CONNECTED && !st.checking) {
                log("API keys changed, re-checking reputation")
                launchCheck(force = true)
            }
        }
    }

    /**
     * (Re)builds everything. Never call it from a worker ([workers], [checkJob]): its teardown cancels them, which
     * would abort this connect half way. Use [reconnectAsync] there.
     */
    private suspend fun connect(reason: String) {
        interruptWaits() // whatever is being built now is replaced anyway
        lock.withLock {
            log("connect ($reason)")
            // Keep the old TUN until the new one is established, so a reconnect never leaks traffic.
            val oldTun = tun
            tun = null
            try {
                connectLocked()
            } catch (e: CancellationException) {
                log("connect aborted")
                throw e
            } catch (e: Exception) {
                log("connect failed", e)
                stopKeepingTun()
                fail(describe(e))
            } finally {
                // Light Direct, a pause or the tailnet-only VPN block nothing and never open a gate: a restart's hold
                // ends here, or it would outlive it and override a kill switch that is off.
                if (light || paused || tailnetOnly) restartHold = false
                // The old TUN is closed only once a new one replaced it. Without a new one, the kill switch keeps the
                // old one: nothing reads it any more, so traffic stays blocked instead of going direct.
                when {
                    tun != null && tun !== oldTun -> runCatching { oldTun?.close() }
                    // Paused without the tailnet: no VPN at all, traffic goes direct on purpose.
                    tun == null && blocking() && !paused -> tun = oldTun
                    tun == null -> runCatching { oldTun?.close() }
                }
                holdTraffic()
            }
        }
    }

    /**
     * After a connect that failed: with the kill switch a TUN has to be there, also when there was no old one to keep (a new
     * process with no usable account). Without it apps went direct under a status that said "blocked". Nothing reads this
     * one, the next connect replaces it. Under [lock].
     */
    private suspend fun holdTraffic() {
        if (TunnelState.status.value.phase != Phase.PROXY_DOWN || workers.isNotEmpty()) return
        if (needsHold(tunHeld = tun != null, blocking = blocking(), direct = directAttempt, alive = scope.isActive)) {
            tun = runCatching {
                val s = container.settings.current()
                buildTun(Profile.chainOnly(s.chain, s), s.bypassLan, hold = true)
            }.onFailure { log("couldn't block traffic", it) }.getOrNull()
            log(if (tun != null) "traffic blocked until a connect works" else "couldn't block traffic: no VPN interface")
        }
        TunnelState.update { it.copy(direct = tun == null, trafficBlocked = tun != null) }
    }

    /** Failure while (re)connecting: stop everything; with the kill switch keep the TUN up so traffic stays blocked. */
    private fun stopKeepingTun() = if (blocking()) teardownKeepingTun() else teardown()

    /** Runs [connect] in its own job, so callers inside workers aren't cancelled by its teardown. */
    private fun reconnectAsync(reason: String) {
        scope.launch { connect(reason) }
    }

    /** Builds the tunnel; [connect] closes the previous TUN once this established a new one. */
    private suspend fun connectLocked() {
        run {
            teardown()
            directAttempt = false
            var s = container.settings.current()
            tailnetOn = s.tailnet.enabled
            // The settings collector may not have run yet in a new process: these decide what a failure below does.
            killSwitch = s.killSwitch
            if (!s.wasConnected) {
                log("ResProxy is off: stopping")
                directAttempt = true
                container.tailnet.useExit("")
                userStopped = true
                return stopService()
            }
            if (!userStopped) wantConnected = true
            Pause.until(this)?.let { until -> directAttempt = true; return enterPause(until, s.tailnet.enabled) }
            if (s.directLight) {
                if (!lockdown()) { directAttempt = true; return connectLight(s) }
                log("Direct with the tailnet: \"Block connections without VPN\" is on, so all traffic goes through the VPN")
            }
            if (s.connection.sticky && s.proxyType == ProxyType.RESIDENTIAL && s.chain.hop(HopKind.PROXY) != null) {
                // Remember the session for this provider + location (new one if none), so switching back reuses it.
                container.settings.update { it.withSession(it.sessionId.ifEmpty { Presets.newSessionId() }) }
                s = container.settings.current()
            }
            // Before the profile: a change made from here on differs from these keys, so watchSettings applies it.
            val built = keys(s)
            val p = container.connectionProfile()
            val justTurnedOn = proxyJustTurnedOn
            proxyJustTurnedOn = false
            // The proxy was already on (restart, repair, keep-alive) and its account or static proxy is gone: keep it on,
            // traffic blocked and retrying, as before the tailnet. Turning it off here would send traffic direct.
            if (p == null && !justTurnedOn) return fail("Add your ${s.provider.label} account first")
            if (p == null) {
                // Just turned on without an account: nothing to retry until the user adds one, so it goes back off.
                wantConnected = false
                container.settings.update { it.copy(wasConnected = false) }
                log("no ${s.provider.label} account: ResProxy stays off")
                return fail("Add your ${s.provider.label} account first")
            }
            profile = p
            builtWith = built
            rules.prime(s)
            TunnelState.update {
                TunnelStatus(phase = Phase.CONNECTING, profileId = p.id, profileName = displayName(p, s.location.label), sessionId = p.sessionId)
            }
            val full = p.tunnelMode == TunnelMode.FULL
            // Full tunnel: capture all traffic of the routed apps before any upstream I/O.
            if (full) {
                val assumedLockdown = lockdown()
                tun = buildTun(p, s.bypassLan) ?: return fail("VPN permission not granted")
                // Android reports "Block connections without VPN" only once our VPN is up; the LAN routes depend on it.
                // Rebuild the TUN right away instead of a whole reconnect later (watchSettings would see the change).
                if (lockdown() != assumedLockdown) {
                    log("lockdown ${if (lockdown()) "on" else "off"}: rebuilding the TUN routes")
                    val first = tun
                    tun = buildTun(p, s.bypassLan) ?: return fail("VPN permission not granted")
                    runCatching { first?.close() }
                }
                builtWith = built.copy(tun = tunKey(s, lockdown()))
            } else {
                // Proxy only: the system proxy (no upstream yet: it refuses) and the TUN before any upstream I/O, as in
                // full mode. Built after the upstream, a failed first connect left apps direct with no TUN at all (A3).
                systemProxy = LocalHttpProxy(null, gate, container.tailnet::route, tailnetUp, tailnetDown, rules::route, health = relayHealth).also { it.start() }
                tun = buildTun(p, false) ?: return fail("VPN permission not granted")
            }
            lastIpLookAt = SystemClock.elapsedRealtime()
            workers = listOf(scope.launch { statsLoop(if (p.proxy) p.id else "") }, scope.launch { healthLoop() })
            registerNetworkCallback()
            if (!reloadChain()) return
            try {
                startChain()
                startUpstream(p)
                if (full) startHev()
            } catch (e: IllegalArgumentException) {
                stopKeepingTun()
                return fail(e.message ?: "Invalid connection settings")
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                log("tunnel start failed", e)
                if (!onProxyFailure(e)) return
            }
            TunnelState.update {
                if (it.phase == Phase.PROXY_DOWN) it else it.copy(phase = Phase.CONNECTED, connectedAt = System.currentTimeMillis(), message = null)
            }
            launchCheck(force = false)
        }
    }

    /**
     * Proxy off, tailnet on: a VPN that carries only tailnet addresses (like the Tailscale app). Everything else goes
     * direct; no proxy, gate, checks or repairs. DNS goes to [Tailnet.DNS] (routed into the TUN), which the relay answers:
     * tailnet names from the node, the rest from the network's resolver.
     */
    private suspend fun connectTailnetOnly() {
        container.tailnet.useExit("")
        tailnetOnly = true
        TunnelState.update { TunnelStatus(phase = Phase.CONNECTING, trafficBlocked = false) }
        tun = buildTailnetTun() ?: return fail("VPN permission not granted")
        socksBridge = LocalSocksServer(
            null, relayHealth, gate = null, tailnet = container.tailnet::route, tailnetUp = tailnetUp, tailnetDown = tailnetDown,
            localDns = tailnetDns::answer, login = LocalLogin(),
        ).also { it.start() }
        startHev()
        workers = listOf(scope.launch { tailnetOnlyLoop() })
        log("tailnet-only VPN up (proxy off)" + if (lockdown()) "; \"Block connections without VPN\" is on, so nothing else has internet" else "")
        TunnelState.update {
            TunnelStatus(phase = Phase.TAILNET_ONLY, trafficBlocked = false, connectedAt = System.currentTimeMillis(), message = if (lockdown()) LOCKDOWN_MESSAGE else null)
        }
    }

    /**
     * The light Direct VPN: the tailnet-only VPN, shown as the chain connected, plus a check of this phone's own IP
     * (warn only) on connect, on every network switch and every 30 minutes.
     */
    private suspend fun connectLight(s: AppSettings) {
        log("chain “${s.chain.name}” is direct: " + if (s.tailnet.enabled) "only the tailnet goes through the VPN" else "nothing goes through the VPN (tailnet off)")
        connectTailnetOnly()
        if (tun == null) return
        // Android reports "Block connections without VPN" only once our VPN is up: with it nothing outside the VPN has
        // internet, so the next connect (which sees it now) builds the full one.
        if (lockdown()) {
            log("\"Block connections without VPN\" is on: Direct goes through the full VPN instead")
            reconnectAsync("Block connections without VPN is on")
            return
        }
        light = true
        lightChain = s.activeChain
        lightTailnetDns = s.dnsAddresses(s.chain) == listOf(DNS_TAILNET)
        TunnelState.update {
            TunnelStatus(phase = Phase.CONNECTED, light = true, trafficBlocked = false, connectedAt = System.currentTimeMillis(),
                profileId = "chain:" + s.chain.id, profileName = s.chain.name)
        }
        workers = workers + scope.launch {
            while (true) {
                delay(LIGHT_RECHECK_MS)
                launchLightCheck(force = false)
            }
        }
        lightNetworkCallback()
        launchLightCheck(force = false)
    }

    /** A new network has another IP: check it (the tailnet-only VPN has no network callback of its own). */
    private fun lightNetworkCallback() {
        unregisterNetworkCallback()
        val cm = getSystemService(ConnectivityManager::class.java)
        val known = java.util.Collections.synchronizedSet(mutableSetOf<Network>())
        val cb = object : ConnectivityManager.NetworkCallback() {
            // The first callbacks list what's there (the check on connect covers them); later ones are a switch.
            override fun onAvailable(network: Network) {
                if (known.add(network) && light && checkJob?.isActive != true) launchLightCheck(force = false, delayMs = 3_000)
            }
            override fun onLost(network: Network) {
                known.remove(network)
                if (light) launchLightCheck(force = false, delayMs = 3_000)
            }
        }
        val req = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        runCatching { cm.registerNetworkCallback(req, cb) }.onSuccess { netCallback = cb }
    }

    private fun launchLightCheck(force: Boolean, delayMs: Long = 0) {
        checkJob?.cancel()
        checkJob = scope.launch {
            if (delayMs > 0) delay(delayMs)
            if (!light) return@launch
            val s = container.settings.current()
            if (!s.recheckOnConnect && !force) return@launch
            TunnelState.update { it.copy(checking = true) }
            val ip = try {
                container.reputation.exitIp(null).ip
            } catch (e: Exception) {
                if (!isActive || !light) return@launch
                TunnelState.update { it.copy(checking = false, exitIp = null, report = null, ipWarning = "Couldn't check the IP (${e.message})") }
                return@launch
            }
            if (!light) return@launch
            TunnelState.update { if (it.exitIp == ip) it else it.copy(exitIp = ip, report = null) }
            val report = container.reputation.check(ip, force)
            if (!isActive || !light) return@launch
            val warning = when {
                report.verdict == Verdict.UNKNOWN -> "No reputation source answered"
                report.verdict.severity >= s.rotateThreshold.severity -> "IP is ${verdictWord(report.verdict)}"
                else -> null
            }
            if (warning != null && report.verdict != Verdict.UNKNOWN && lightWarnedIp != ip) {
                lightWarnedIp = ip
                log("IP $ip is ${verdictWord(report.verdict)} (direct, warn only)")
                notifyRotation("Your IP $ip is ${verdictWord(report.verdict)}. Apps use it directly (chain “${s.chain.name}”).")
            }
            TunnelState.update { it.copy(report = report, checking = false, ipWarning = warning) }
        }
    }

    /**
     * Paused: the proxy is off, traffic goes direct with the real IP. With the tailnet on, the tailnet-only VPN carries
     * its routes; without it there is no TUN at all (with "Block connections without VPN" nothing has internet then).
     * A worker connects when the pause ends (by the wall clock, checked at least every 30 s).
     */
    private suspend fun enterPause(until: Long, tailnet: Boolean) {
        paused = true
        if (tailnet) {
            connectTailnetOnly()
            if (tun == null) {
                if (TunnelState.status.value.phase == Phase.ERROR) return // stopping for good (no VPN permission)
                // No TUN (connect closes the old one while paused): traffic goes direct, only the tailnet is missing.
                // The supervisor retries, which re-enters the pause.
                TunnelState.update {
                    TunnelStatus(phase = Phase.PAUSED, trafficBlocked = false, pausedUntil = until, connectedAt = System.currentTimeMillis(),
                        message = "Proxy paused: apps use this phone's own IP. The tailnet's VPN couldn't start (retrying).")
                }
                return
            }
        } else {
            container.tailnet.useExit("")
        }
        val loop = scope.launch {
            while (true) {
                val left = until - System.currentTimeMillis()
                if (left <= 0) break
                delay(minOf(left, 30_000L))
            }
            // The alarm may have ended it at the same moment: only one of them reconnects.
            if (!Pause.finish(this@ProxyVpnService)) return@launch
            log("pause over")
            reconnectAsync("pause ended")
        }
        workers = workers + loop
        val note = if (lockdown()) " \"Block connections without VPN\" is on, so apps have no internet until then." else ""
        TunnelState.update {
            TunnelStatus(phase = Phase.PAUSED, trafficBlocked = false, pausedUntil = until, connectedAt = System.currentTimeMillis(),
                message = (if (tailnet) "Proxy paused, the tailnet keeps working." else "Proxy paused: apps use this phone's own IP.") + note)
        }
    }

    /** Only the tailnet's ranges, accepted subnet routes and its DNS; with the tailnet off (light Direct) nothing. */
    private fun buildTailnetTun(): ParcelFileDescriptor? {
        val withTailnet = tailnetOn
        val b = Builder()
            .setSession(if (withTailnet) "Tailnet" else "Direct")
            .setMtu(HevConfig.MTU)
            .addAddress(HevConfig.TUN_V4, 32)
            .addAddress(HevConfig.TUN_V6, 128)
            .addDisallowedApplication(packageName)
            .setConfigureIntent(
                PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
            )
        if (!withTailnet) return b.establish()?.also { tunRoutes = emptySet(); tunRoutesMatter = false }
        b.addDnsServer(Tailnet.DNS)
        Routes.TAILNET.forEach { b.addRoute(it.address, it.prefix) }
        val subnets = container.tailnet.tunRoutes()
        Routes.subnets(subnets).forEach { b.addRoute(it.address, it.prefix) }
        return b.establish()?.also { tunRoutes = subnets.toSet(); tunRoutesMatter = true }
    }

    /** Tailnet-only VPN: restarts a tunnel engine that died and keeps the notification's tailnet address current. */
    private suspend fun tailnetOnlyLoop() {
        val nm = getSystemService(NotificationManager::class.java)
        var shown: String? = null
        while (scope.isActive) {
            delay(TICK_MS)
            if (hevRunning && !TunnelNative.TProxyIsRunning()) {
                log("tunnel engine stopped by itself, reconnecting")
                reconnectAsync("$ENGINE_REASON stopped")
                return
            }
            val text = tailnetLine()
            if (text != shown) { shown = text; nm.notify(NOTIFICATION_ID, buildNotification()) }
        }
    }

    private fun tailnetLine(): String {
        val st = container.tailnet.ui.value.status
        return when {
            st == null -> "Starting…"
            st.running -> listOfNotNull(st.dnsName.substringBefore('.').ifEmpty { null }, st.ips.firstOrNull()).joinToString(" · ")
            st.needsLogin -> "Waiting for sign-in (Settings → Tailnet)"
            else -> "Connecting…"
        }
    }

    /**
     * (Re)resolves the VPN to chain through (imported profile or a Mullvad server) and stops the old one.
     * Returns false if the tunnel was torn down.
     */
    private suspend fun reloadChain(): Boolean {
        val seq = waitSeq
        // Gone from here on: a probe or check that runs meanwhile fails because of the rebuild, not because of the proxy.
        upstream = null
        ChainEngine.stop()
        chainConfig = null
        // The new chain decides (a chain without a VPN hop never set it back, J3).
        chainError = null
        val s = container.settings.current()
        val c = s.chain
        chainDns = s.dnsAddresses(c)
        warnOnly = c.warnOnly
        val exit = c.hop(HopKind.EXIT)
        exitNode = exit?.exitNode.orEmpty()
        if (exit == null) {
            // The rule chains may need one (only while this chain has none).
            container.tailnet.useExit(s.rulePlan().exitNode.orEmpty())
            TunnelState.update { it.copy(exitName = null) }
        } else {
            val name = exit.exitNodeName.ifEmpty { exit.exitNode }
            TunnelState.update { it.copy(exitName = name) }
            val err = when {
                !s.tailnet.enabled -> "Turn the tailnet on to use the exit node $name"
                else -> container.tailnet.useExit(exit.exitNode)
            }
            // Never without the exit node: that would send the traffic out of this phone's own connection.
            if (err != null || !waitExit(exit.exitNode, seq)) {
                return IOException("Exit node $name: " + (err ?: "not reachable")).let { chainError = it; onProxyFailure(it) }
            }
            log("exit node: $name")
        }
        if (s.chain.hop(HopKind.VPN) == null) {
            TunnelState.update { it.copy(chainName = null, vpnPingMs = null) }
            return true
        }
        return try {
            val (name, cfg) = container.resolveVpn(s) ?: throw IOException("pick the chain's VPN again")
            chainConfig = cfg
            log("VPN: $name" + (container.vpn.mullvad()?.device?.takeIf { VpnExit.parse(s.vpnExit) is VpnExit.Mullvad }?.let { ", device ${it.name}" } ?: ""))
            TunnelState.update { it.copy(chainName = name, vpnPingMs = null) }
            true
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            log("VPN chain", e)
            // Never fall back to an unchained connection: that would show the real IP to the proxy.
            TunnelState.update { it.copy(chainName = null) }
            IOException("VPN: ${e.message ?: e.javaClass.simpleName}").let { chainError = it; onProxyFailure(it) }
        }
    }

    /**
     * Waits for exit node [id] to carry traffic, up to [EXIT_WAIT_MS]. This holds [lock], so it gives up at once when a
     * Disconnect, a reconnect or another chain needs it ([interruptWaits]; [seq] from when the build began).
     */
    private suspend fun waitExit(id: String, seq: Int): Boolean {
        val until = SystemClock.elapsedRealtime() + EXIT_WAIT_MS
        while (SystemClock.elapsedRealtime() < until) {
            if (seq != waitSeq || userStopped) return false
            if (container.tailnet.waitExit(id, 1_000)) return true
            delay(100)
        }
        return false
    }

    /** Why the VPN or exit node couldn't be set up; the upstream must not start without it ([startChain] says this). */
    private var chainError: IOException? = null
    /** The proxy is paused ([Pause]); the tailnet-only VPN or nothing runs meanwhile. */
    @Volatile private var paused = false
    /** The active chain's exit node ("" = none), DNS for the engine, and whether a bad IP only warns. */
    private var exitNode = ""
    private var chainDns: List<String> = emptyList()
    private var warnOnly = false

    /**
     * "New IP" by the user: residential gets a new sticky session, ISP the account's next ISP proxy, mobile a new IP
     * from its change-IP link (or the next proxy without one). False when there's nothing to change to (message shown).
     */
    private suspend fun newIp(): Boolean {
        val p = profile ?: return false
        if (!p.proxy) {
            TunnelState.update { it.copy(message = "This chain ends without a proxy, so its IP can't be changed here") }
            return false
        }
        waitingForUser = false
        val st = p.static ?: run { switchSession(Presets.newSessionId()); return true }
        if (st.type == ProxyType.MOBILE && st.rotateUrl.isNotBlank()) {
            if (upstream == null) {
                // Nothing is built: a new modem IP wouldn't help, and the wait for it would hide the retries.
                TunnelState.update { it.copy(message = "Not connected yet, so the IP can't be changed now — still retrying") }
                return false
            }
            return rotateMobile(st)
        }
        if (nextStatic(st, emptySet())) return true
        TunnelState.update {
            it.copy(message = if (st.type == ProxyType.MOBILE) "This mobile proxy has no change-IP link (Settings → Providers)"
            else "This is your only ${st.type.label} proxy — add more in Settings → Providers")
        }
        return false
    }

    /** Switches to the next proxy of the same type not in [skip]; false when there is none (or [gen] is stale). */
    private suspend fun nextStatic(cur: StaticProxy, skip: Set<String>, gen: Long? = null): Boolean {
        val s = container.settings.current()
        val list = container.accounts.get(s.provider)?.proxies(cur.type).orEmpty()
        val i = list.indexOfFirst { it.id == cur.id }
        val next = (1 until list.size).map { list[(i + it).mod(list.size)] }
            .firstOrNull { it.id != cur.id && it.id !in skip } ?: return false
        log("switching to ${cur.type} proxy ${next.label}")
        return switchSession("", gen, proxyId = next.id)
    }

    /** Asks the modem for a new IP through the proxy's change-IP link; traffic stays blocked until it's checked. */
    private suspend fun rotateMobile(st: StaticProxy): Boolean {
        blockTraffic()
        val before = TunnelState.status.value.phase
        TunnelState.update { it.copy(phase = Phase.ROTATING, exitIp = null, report = null, message = "Asking the modem for a new IP…") }
        var error: String? = null
        try {
            // The IPRoyal API token goes only with a proxy of the IPRoyal account (and only to IPRoyal's API, see rotate()).
            val provider = container.settings.current().provider
            val token = if (provider == Provider.IPROYAL) container.accounts.get(provider)?.apiToken2.orEmpty() else ""
            val result = runCatching { withContext(Dispatchers.IO) { Providers.rotate(st.rotateUrl, token) } }
            result.onSuccess { log("mobile IP change requested: ${it.ifEmpty { "ok" }}") }
            result.onFailure { log("mobile IP change failed: ${it.message}") }
            error = result.exceptionOrNull()?.let { e -> "Couldn't change the mobile IP: ${e.message}" }
            // The modem reconnects to the carrier: give it time before checking the new IP.
            delay(MOBILE_ROTATE_WAIT_MS)
        } finally {
            // Also when cancelled: a phase left on ROTATING is one no loop repairs or checks again.
            TunnelState.update { if (it.phase == Phase.ROTATING) it.copy(phase = afterRotating(before), message = error) else it }
        }
        return true
    }

    /**
     * New sticky session (and/or new location / selected proxy from settings) while keeping the TUN up. [gen]: the gate
     * generation an automatic switch was decided at; false (nothing done) when traffic was blocked by someone else since,
     * e.g. the user picked another IP: the decision was about an exit that is gone.
     *
     * Only the session, place or proxy may change here. When the chain changed too (another chain or VPN picked less than
     * [watchSettings]' debounce ago), the whole chain is built instead: a session swap would run the new chain without its
     * VPN or exit node.
     */
    private suspend fun switchSession(sessionId: String, gen: Long? = null, proxyId: String? = null): Boolean {
        lock.withLock {
            val built = builtWith
            val old = profile
            if (old == null || built == null) return false
            if (gen != null && gen != gateGen) {
                log("the exit changed meanwhile: not switching it again")
                return false
            }
            val active = container.settings.current().activeChain
            if (keys().chain != built.chain) {
                log("the chain changed: building it instead of switching the session")
                applyChain()
                return true
            }
            blockTraffic()
            container.settings.update { s ->
                if (s.activeChain != active) return@update s
                val v = if (proxyId != null) s.copy(proxyId = proxyId) else s
                if (v.proxyType == ProxyType.RESIDENTIAL) v.withSession(sessionId) else v
            }
            // Only the upstream part is rebuilt; a chain, TUN or check change that isn't stays different and is applied.
            val upstreamKey = keys().upstream
            val p = container.connectionProfile(sessionId)?.onTunOf(old) ?: run { noAccount(); return true }
            profile = p
            val label = container.settings.current().location.label
            TunnelState.update {
                it.copy(phase = Phase.ROTATING, sessionId = sessionId, exitIp = null, report = null, profileName = displayName(p, label))
            }
            builtWith = built.copy(upstream = upstreamKey)
            if (restartUpstream(p)) TunnelState.update { it.copy(phase = Phase.CONNECTED, message = null) }
            return true
        }
    }

    /** The account or proxy the chain needs is gone: nothing may go on through the old one; the health loop retries. */
    private suspend fun noAccount() {
        upstream = null
        ChainEngine.stop()
        onProxyFailure(IOException("Add your ${container.settings.current().provider.label} account first"))
    }

    /** The TUN stays as built, so what this profile says about it does too (a change to it reconnects). */
    private fun Profile.onTunOf(old: Profile) = copy(tunnelMode = old.tunnelMode, splitMode = old.splitMode, apps = old.apps)

    /** Re-reads the profile (credentials, gateway, protocol) and restarts the upstream. */
    private suspend fun rebuild(restartEngine: Boolean = false): Boolean {
        val s0 = container.settings.current()
        if (s0.connection.sticky && s0.proxyType == ProxyType.RESIDENTIAL && s0.chain.hop(HopKind.PROXY) != null && s0.sessionId.isEmpty()) {
            // A place without a remembered session (another chain, a pushed place): never a sticky profile without one
            // (every connection would get a new IP).
            container.settings.update { if (it.sessionId.isEmpty()) it.withSession(Presets.newSessionId()) else it }
        }
        val p = container.connectionProfile()?.let { n -> profile?.let { n.onTunOf(it) } ?: n } ?: run { noAccount(); return false }
        if (p.sessionId.isNotEmpty()) TunnelState.update { it.copy(sessionId = p.sessionId) }
        val label = container.settings.current().location.label
        profile = p
        TunnelState.update { it.copy(profileName = displayName(p, label)) }
        return restartUpstream(p, restartEngine)
    }

    /**
     * Returns false if the upstream could not be restarted (state already updated). The relay keeps its port and the
     * tunnel engine keeps running unless [restartEngine]: restarting hev empties its fake-IP DNS table, and every
     * address apps still have cached (browsers keep them for a minute) then points nowhere or at a different site.
     */
    private suspend fun restartUpstream(p: Profile, restartEngine: Boolean = false): Boolean {
        if (restartEngine) stopHev()
        httpProxy?.stop(); httpProxy = null
        // Refuse new app connections until the new upstream is up (never via an old, possibly unchained one). Both
        // relays keep their ports: the TUN (and proxy-only's system proxy setting) stays as it is.
        systemProxy?.let { it.upstream = null; it.closeConnections() }
        socksBridge?.let { it.upstream = null; it.closeConnections() }
        if (p.tunnelMode != TunnelMode.FULL) { socksBridge?.stop(); socksBridge = null }
        if (p.tunnelMode == TunnelMode.FULL) { systemProxy?.stop(); systemProxy = null }
        upstream = null
        return try {
            startChain()
            startUpstream(p)
            if (p.tunnelMode == TunnelMode.FULL && !hevRunning) startHev()
            if (p.tunnelMode == TunnelMode.PROXY_ONLY && systemProxy == null) error("Proxy-only relay missing")
            true
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            log("upstream restart failed", e)
            onProxyFailure(e)
            false
        }
    }

    /**
     * Kill switch on: stay up with traffic blocked and keep retrying. Off: disconnect so traffic goes direct.
     * Returns true if the tunnel stays up.
     */
    private fun onProxyFailure(e: Throwable): Boolean {
        val msg = describe(e)
        val blocked = { TunnelState.update { it.copy(phase = Phase.PROXY_DOWN, checking = false, message = "$msg — traffic blocked") } }
        if (blocking()) { blocked(); return true }
        // In its own job, under the lock (callers may hold it) and only for the connection that failed: a late failure
        // must not take down what a reconnect or a rebuild just built.
        val g = connGen
        val up = upstream
        scope.launch {
            lock.withLock {
                if (g != connGen || profile == null || up !== upstream) return@withLock
                if (blocking()) return@withLock blocked() // turned on meanwhile
                teardown()
                fail("$msg — traffic goes direct (kill switch is off)")
            }
        }
        return false
    }

    private fun describe(e: Throwable): String = when (e) {
        is ProxyAuthException -> "${profile?.provider?.label ?: "Proxy"} rejected the proxy username/password (Settings → Accounts)"
        is UnknownHostException -> "No network / can't resolve proxy host"
        else -> e.message ?: e.javaClass.simpleName
    }

    private fun teardown() {
        checkJob?.cancel(); checkJob = null
        ipLook?.cancel(); ipLook = null
        synchronized(gate) { gateGen++; gate.close(); cleanIp = null }
        waitingForUser = false
        workers.forEach { it.cancel() }; workers = emptyList()
        unregisterNetworkCallback()
        stopHev()
        runCatching { tun?.close() }; tun = null
        httpProxy?.stop(); httpProxy = null
        systemProxy?.stop(); systemProxy = null
        socksBridge?.stop(); socksBridge = null
        upstream = null
        ChainEngine.stop()
        rules.stopNow()
        chainConfig = null
        chainError = null
        exitNode = ""
        chainDns = emptyList()
        configFile.delete()
        profile = null
        builtWith = null
        connGen++
        proxyRtt = null
        failedRepairs = 0
        hevBase = 0L to 0L; hevLast = 0L to 0L
        tailnetOnly = false
        light = false
        lightTailnetDns = false
        paused = false
        TunnelState.update { if (it.phase == Phase.ERROR) it else TunnelStatus() }
    }

    /** teardown() but leaves the TUN open: with the kill switch, a failed reconnect keeps blocking traffic. */
    private fun teardownKeepingTun() {
        val keep = tun
        tun = null
        teardown()
        tun = keep
    }

    /**
     * The tunnel couldn't be (re)built. If the user wants it on, stay in the foreground and let the supervisor retry
     * with backoff (traffic stays blocked with the kill switch). Without the user wanting it, or without VPN
     * permission, stop.
     */
    private fun fail(message: String) {
        val retry = wanted() && !userStopped && VpnService.prepare(this) == null
        log("failed: $message" + if (retry) " (retrying)" else " (stopping)")
        if (retry && !wantConnected) {
            // The tailnet-only VPN failed (the proxy is off, nothing is blocked).
            TunnelState.update { TunnelStatus(phase = Phase.TAILNET_ONLY, message = "Tailnet: $message — retrying", trafficBlocked = false) }
        } else if (retry) {
            // Within a connect, holdTraffic() corrects this once it is known whether a TUN is held.
            val direct = tun == null
            TunnelState.update {
                TunnelStatus(phase = Phase.PROXY_DOWN, message = "$message — retrying", direct = direct, trafficBlocked = !direct, repairs = it.repairs)
            }
        } else {
            TunnelState.update { TunnelStatus(phase = Phase.ERROR, message = message) }
            stopService()
        }
    }

    private fun stopService() {
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun displayName(p: Profile, location: String) = "${p.name} · $location"

    // endregion

    // region plumbing

    /** The VPN couldn't be set up: nothing may start without it (never an unchained connection). */
    private fun startChain() {
        chainError?.let { throw it }
    }

    /**
     * Starts the chain in the Go engine ([ChainEngine]: [VPN →] proxy) and the local servers in front of it. Hostnames
     * the first hop needs (the VPN's endpoint, or the proxy's without a VPN) are resolved here, with DoH fallback, on
     * every build (repairs re-resolve); behind the VPN its DNS resolves the proxy's.
     */
    private suspend fun startUpstream(p: Profile) {
        val direct = if (p.proxy) Presets.build(p) else null
        if (direct != null) {
            require(direct.host.isNotBlank()) { "Proxy host is empty" }
            require(direct.username.isNotBlank()) { "Username is empty" }
        }
        val resolve = { h: String -> Resolver.resolve(h).hostAddress ?: h }
        val vpn = chainConfig
        val exit = exitNode
        val hops = buildList {
            if (exit.isNotEmpty()) add(ChainEngine.Hop.Exit(exit))
            // Only the first hop's names are resolved here; behind an exit node or VPN the chain resolves them.
            if (vpn != null) add(ChainEngine.Hop.Vpn(vpn.toWgQuick(if (exit.isEmpty()) resolve else { h -> h })))
            if (direct != null) add(ChainEngine.Hop.Proxy(if (vpn == null && exit.isEmpty()) direct.copy(host = resolve(direct.host)) else direct))
        }
        // Whatever went wrong before: a chain never runs without one of its hops (no hops at all = direct).
        val kinds = hops.map { when (it) { is ChainEngine.Hop.Exit -> HopKind.EXIT; is ChainEngine.Hop.Proxy -> HopKind.PROXY; else -> HopKind.VPN } }
        if (!sameHops(container.settings.current().chain.hops.map { it.hopKind }, kinds)) throw IOException("The chain changed while it was built")
        ChainEngine.start(hops, chainDns)
        if (vpn != null) chainStartedAt = SystemClock.elapsedRealtime()
        // UDP can't go through the engine: only straight to a SOCKS5 proxy that is the whole chain.
        val up = Upstream(ChainEngine.endpoint, udpEndpoint = if (vpn == null && exit.isEmpty()) direct else null)
        upstream = up
        httpProxy = LocalHttpProxy(up, token = LocalLogin.randomToken(16)).also { it.start() }
        // hev always goes through our relay: fresh DNS per connection and visibility into whether app traffic works.
        if (p.tunnelMode == TunnelMode.FULL) {
            val bridge = socksBridge
            if (bridge != null) bridge.upstream = up
            else socksBridge = LocalSocksServer(
                up, relayHealth, gate, lanDirect = { bypassLan },
                tailnet = container.tailnet::route, tailnetUp = tailnetUp, tailnetDown = tailnetDown,
                rules = rules::route, login = LocalLogin(),
            ).also { it.start() }
        } else {
            val sp = systemProxy
            if (sp != null) sp.upstream = up
            else systemProxy = LocalHttpProxy(up, gate, container.tailnet::route, tailnetUp, tailnetDown, rules::route, health = relayHealth).also { it.start() }
        }
        // Chains that share this chain's VPN tunnel lost it: the rules rebuild them (and apply any change).
        scope.launch { runCatching { rules.apply(activeRebuilt = true) }.onFailure { log("rules", it) } }
    }

    private fun startHev() {
        val fd = tun ?: return
        val bridge = socksBridge ?: error("Relay not started")
        configFile.writeText(HevConfig.build("127.0.0.1", bridge.port, bridge.login?.user, bridge.login?.pass))
        if (!TunnelNative.TProxyStartService(configFile.absolutePath, fd.fd)) error("Tunnel engine failed to start")
        hevRunning = true
    }

    /**
     * Apps' traffic can flow (S1): full mode needs the TUN, the relay and a live tunnel engine reading it; proxy-only
     * the system proxy. The upstream answering a probe says nothing about this: the probe doesn't go through hev.
     */
    private fun engineReady(): Boolean {
        val p = profile ?: return false
        if (p.tunnelMode != TunnelMode.FULL) return systemProxy != null
        return tun != null && socksBridge != null && hevRunning && runCatching { TunnelNative.TProxyIsRunning() }.getOrDefault(false)
    }

    private fun stopHev() {
        if (hevRunning) {
            runCatching { TunnelNative.TProxyStopService() }
            hevRunning = false
        }
    }

    /** [hold]: a TUN that only blocks (nothing reads it, no system proxy). */
    private fun buildTun(p: Profile, bypassLan: Boolean, hold: Boolean = false): ParcelFileDescriptor? {
        val b = Builder()
            .setSession(p.name)
            .setMtu(HevConfig.MTU)
            .addAddress(HevConfig.TUN_V4, 32)
            .addAddress(HevConfig.TUN_V6, 128)
            .setConfigureIntent(
                PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
            )
        // With "Block connections without VPN" Android drops everything routed outside the VPN, LAN included.
        // Then the LAN stays in the TUN and the relay connects LAN targets directly instead.
        val lan = bypassLan && p.tunnelMode == TunnelMode.FULL && !lockdown()
        Routes.v4(lan).forEach { b.addRoute(it.address, it.prefix) }
        Routes.v6(lan).forEach { b.addRoute(it.address, it.prefix) }
        // Accepted tailnet subnet routes (e.g. the home LAN while away): in the TUN, so the relay sends them to the
        // tailnet. Without LAN bypass (or with lockdown) the whole space is routed already.
        val subnets = if (lan) container.tailnet.tunRoutes() else emptyList()
        Routes.subnets(subnets).forEach { b.addRoute(it.address, it.prefix) }
        // Also in proxy-only mode, where nothing answers it: without a DNS server of its own, a VPN's apps look names up
        // with the network's, which shows them to the ISP. Apps that use the proxy leave their lookups to it.
        b.addDnsServer(HevConfig.MAPDNS)
        if (p.tunnelMode != TunnelMode.FULL && !hold && Build.VERSION.SDK_INT >= 29) {
            // Proxy-only: proxy-aware apps use the local proxy; everything else hits an unread TUN (blocked).
            b.setHttpProxy(ProxyInfo.buildDirectProxy("127.0.0.1", systemProxy!!.port))
        }
        applySplit(b, p)
        return b.establish()?.also { tunRoutes = subnets.toSet(); tunRoutesMatter = lan }
    }

    private fun lockdown() = Build.VERSION.SDK_INT >= 29 && isLockdownEnabled

    /**
     * Bumped by every [blockTraffic]: a check that started before (another session, a rebuild) mustn't open the gate
     * for the new, unchecked exit when its answer comes in (A7).
     */
    @Volatile private var gateGen = 0L

    /**
     * Closes the gate and drops apps' open connections: the exit IP is new or not (yet) known to be clean. Returns the new
     * generation.
     */
    private fun blockTraffic(): Long {
        val gen = synchronized(gate) {
            gate.close()
            cleanIp = null
            ++gateGen
        }
        waitingForUser = false
        socksBridge?.closeConnections()
        systemProxy?.closeConnections()
        TunnelState.update { it.copy(trafficBlocked = true, ipWarning = null) }
        return gen
    }

    /** Opens the gate for [ip]; false (nothing done) when [gen] is from before the last [blockTraffic]. */
    private fun allowTraffic(ip: String?, gen: Long): Boolean {
        val opened = synchronized(gate) {
            if (gen == gateGen) { cleanIp = ip; gate.open() }
            gen == gateGen
        }
        if (!opened) {
            log("check result for ${ip ?: "the old exit"} is stale (the exit changed meanwhile): traffic stays blocked")
            return false
        }
        waitingForUser = false
        restartHold = false
        TunnelState.update { it.copy(trafficBlocked = false) }
        return true
    }

    private fun applySplit(b: Builder, p: Profile) {
        val others = p.apps - packageName
        fun installed(pkg: String) = try {
            packageManager.getPackageInfo(pkg, 0); true
        } catch (_: PackageManager.NameNotFoundException) { false }

        if (p.splitMode == SplitMode.ONLY_SELECTED && others.any(::installed)) {
            others.filter(::installed).forEach { b.addAllowedApplication(it) }
        } else {
            // Always exclude ourselves: relay / WireGuard / reputation sockets must not loop into the TUN.
            b.addDisallowedApplication(packageName)
            if (p.splitMode == SplitMode.EXCEPT_SELECTED) others.filter(::installed).forEach { b.addDisallowedApplication(it) }
        }
    }

    /** Wi-Fi ↔ mobile switches leave proxy and VPN sockets dead; rebuild them on the new network. */
    private fun registerNetworkCallback() {
        val cm = getSystemService(ConnectivityManager::class.java)
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        val known = java.util.Collections.synchronizedSet(mutableSetOf<Network>())
        var lostAny = false
        var pending: Job? = null
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                val isNew = known.add(network)
                // Initial callbacks just list what's there; a network appearing after one was lost is a switch.
                if (isNew && lostAny) {
                    log("network switched to $network")
                    pending?.cancel()
                    pending = scope.launch { delay(2000); repair("network changed", force = true); rules.lookSoon() }
                }
            }

            override fun onLost(network: Network) {
                known.remove(network)
                lostAny = true
                log("network lost: $network")
            }
        }
        runCatching { cm.registerNetworkCallback(request, cb) }
            .onSuccess { netCallback = cb }
            .onFailure { log("network callback", it) }
    }

    /** A network with working internet under the VPN: without one, no server is to blame. */
    private fun online(): Boolean = runCatching {
        val cm = getSystemService(ConnectivityManager::class.java)
        @Suppress("DEPRECATION")
        cm.allNetworks.any { n ->
            cm.getNetworkCapabilities(n)?.let { c ->
                c.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) && c.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                    c.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
            } == true
        }
    }.getOrDefault(false)

    private fun unregisterNetworkCallback() {
        netCallback?.let { cb -> runCatching { getSystemService(ConnectivityManager::class.java).unregisterNetworkCallback(cb) } }
        netCallback = null
    }

    /**
     * Rebuilds VPN chain, relay and tunnel engine while keeping the TUN up. Rate-limited unless [force];
     * after repeated repairs that didn't help, reconnects from scratch.
     */
    private suspend fun repair(reason: String, force: Boolean = false) {
        if (!TunnelState.status.value.isActive || light) return
        val now = SystemClock.elapsedRealtime()
        if (!force && now - lastRepairAt < 60_000) return
        lastRepairAt = now
        val g = connGen
        log("repairing connection: $reason")
        val retry = reason == RETRYING
        // The server for a location is fixed per install: a dead one would be tried forever.
        if (reason == VPN_LOST && online() && lostVpn.tryAnother() && container.nextVpnServer()) {
            log("VPN: still no handshake after ${LostVpn.REPAIRS} repairs, trying another server of the location")
        }
        if (!retry && failedRepairs >= 3) {
            // Repairs didn't help: rebuild from scratch. In its own job: this may run inside the health loop, which
            // connect's teardown cancels (that used to abort the reconnect and leave the tunnel down for good).
            failedRepairs = 0
            log("repairs didn't help ($reason), reconnecting")
            reconnectAsync("repair: $reason")
            return
        }
        if (!retry) failedRepairs++
        val mullvad = VpnExit.parse(container.settings.current().vpnExit) is VpnExit.Mullvad
        lock.withLock {
            // Reconnected while waiting for the lock, or (retrying) built by someone else: nothing left to repair.
            if (profile == null || g != connGen || (retry && upstream != null)) return
            if (chainConfig != null && mullvad && reason.startsWith("VPN") && online()) {
                // The device may have been removed on the Mullvad website: then this install is signed out (no silent
                // re-registration, which would take a slot) and the chain reports it.
                runCatching { container.verifyMullvadDevice() }.onFailure {
                    if (it is CancellationException) throw it
                    log("couldn't check the Mullvad device: ${it.message}")
                }
            }
            // The rebuilt chain's exit isn't checked yet (another VPN server, a new proxy connection): the gate closes
            // until the check that follows passes (A7; it opens at once for a chain without a proxy).
            blockTraffic()
            // The TUN isn't rebuilt here: its key stays, so a change to it still reconnects.
            val tunKey = builtWith?.tun
            builtWith = keys().let { it.copy(tun = tunKey ?: it.tun) }
            if (!reloadChain()) return
            val wasDown = TunnelState.status.value.phase == Phase.PROXY_DOWN
            if (rebuild(restartEngine = reason.startsWith(ENGINE_REASON))) {
                TunnelState.update {
                    val repairs = if (retry) it.repairs else it.repairs + 1
                    // Rebuilt, but not known to work yet: the next probe (health loop / check) says CONNECTED.
                    if (wasDown) it.copy(repairs = repairs, message = "Rebuilt the connection ($reason) — waiting for the proxy")
                    else if (retry) it.copy(phase = Phase.CONNECTED, message = null)
                    else it.copy(phase = Phase.CONNECTED, repairs = repairs, message = "Connection repaired ($reason)")
                }
            }
        }
        launchCheck(force = false)
    }

    // endregion

    // region background work

    private suspend fun statsLoop(statsKey: String) {
        var lastDown = 0L; var lastUp = 0L
        // Counted and not saved yet.
        var newDown = 0L; var newUp = 0L
        var tick = 0
        var failing = false
        val nm = getSystemService(NotificationManager::class.java)
        try {
            while (scope.isActive) {
                delay(1000)
                val (down, up) = counters()
                val dDown = (down - lastDown).coerceAtLeast(0); val dUp = (up - lastUp).coerceAtLeast(0)
                lastDown = down; lastUp = up
                newDown += dDown; newUp += dUp
                TunnelState.update {
                    it.copy(downBps = dDown, upBps = dUp, sessionDown = it.sessionDown + dDown, sessionUp = it.sessionUp + dUp)
                }
                tick++
                if (tick % 2 == 0) nm.notify(NOTIFICATION_ID, buildNotification())
                if (tick % 10 == 0 && statsKey.isNotEmpty()) {
                    // A write can fail (disk full): counted again with the next one, never a reason to drop the VPN.
                    try {
                        container.stats.add(statsKey, newDown, newUp)
                        newDown = 0; newUp = 0
                        failing = false
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: Exception) {
                        if (!failing) log("couldn't save the data usage", e)
                        failing = true
                    }
                }
            }
        } finally {
            val (d, u) = newDown to newUp
            if (statsKey.isNotEmpty()) container.appScope.launch {
                runCatching { container.stats.add(statsKey, d, u) }.onFailure { log("couldn't save the data usage", it) }
            }
        }
    }

    /**
     * Monotonic (down, up) byte counters of proxy traffic. hev counts everything apps send through the TUN, tailnet
     * traffic included, so the relay's tailnet bytes are taken out (proxy-only mode counts them separately already).
     */
    private fun counters(): Pair<Long, Long> {
        val (down, up) = engineCounters()
        if (profile?.tunnelMode != TunnelMode.FULL) return down to up
        // Rule traffic (DIRECT, other chains) isn't this chain's either.
        return (down - tailnetDown.get() - rules.down.get()) to (up - tailnetUp.get() - rules.up.get())
    }

    /** hev counters reset on restart, so we track deltas across restarts. */
    private var hevBase = 0L to 0L
    private var hevLast = 0L to 0L
    private fun engineCounters(): Pair<Long, Long> {
        val p = profile ?: return hevLast
        if (p.tunnelMode == TunnelMode.PROXY_ONLY) {
            val h = systemProxy ?: return hevLast
            return h.bytesDown.get() to h.bytesUp.get()
        }
        if (!hevRunning) return hevLast
        val s = runCatching { TunnelNative.TProxyGetStats() }.getOrNull() ?: return hevLast
        // hev counts from its own side: rx = written to the TUN (apps' download), tx = read from it (apps' upload).
        val raw = s[3] to s[1]
        if (raw.first + hevBase.first < hevLast.first || raw.second + hevBase.second < hevLast.second) hevBase = hevLast
        hevLast = (raw.first + hevBase.first) to (raw.second + hevBase.second)
        return hevLast
    }

    /**
     * Every few seconds: are apps' connections through the relay getting answers, is the VPN handshake
     * fresh, latencies. Every [dev.resproxy.data.AppSettings.healthIntervalSec]: an end-to-end probe.
     * When the proxy answers our probe but app traffic or the VPN is broken, rebuilds the plumbing.
     */
    private suspend fun healthLoop() {
        val myGen = connGen
        var fails = 0
        var deadExitProbes = 0
        // Elapsed time: setting the phone's clock mustn't stop the probes.
        var lastProbe = SystemClock.elapsedRealtime()
        var lastPing = 0L
        // S3: the relay's outcomes are read by sequence: a streak counts every failure since the last success (or the
        // gate's last closing), also those that happened before the poll that noticed them.
        var streakFrom = relayHealth.seq
        var okSeen = relayHealth.ok.get()
        val stall = EngineStall()
        // S1: a tunnel engine that didn't start is started again on its own short backoff, not the probe interval.
        var engineFails = 0
        var engineRetryAt = 0L
        var engineDeadLogged = false
        var staleSeen = relayHealth.staleFakeIps.get()
        var staleLoggedAt = NEVER
        var summaryAt = SystemClock.elapsedRealtime()
        var lastHandshakeAt = 0L
        var hsChainStart = 0L
        val recentHandshakes = ArrayDeque<Long>()
        var keyClashWarned = false
        var handshakes = 0
        while (scope.isActive) {
            delay(TICK_MS)
            if (kicked) { kicked = false; lastProbe = NEVER; fails = minOf(fails, 1) }
            val now = SystemClock.elapsedRealtime()
            val interval = container.settings.current().healthIntervalSec.coerceIn(10, 600) * 1000L
            val down = TunnelState.status.value.phase == Phase.PROXY_DOWN
            var suspect: String? = null

            // 1. Real traffic: at least 3 failures on at least 2 different sites and no success for 20 s means apps have
            //    no internet (one dead site alone is never a reason to rebuild everything).
            val okNow = relayHealth.ok.get()
            if (okNow != okSeen) { okSeen = okNow; failedRepairs = 0 }
            if (!gate.isOpen) streakFrom = relayHealth.seq
            val streak = relayHealth.streak(streakFrom)
            if (streak != null && streak.failures >= 3 && streak.hosts >= 2 && relayHealth.now() - streak.since > 20_000) {
                suspect = "apps' connections were failing"
                log("relay: ${streak.failures} failures on ${streak.hosts} sites, no successes; last: ${relayHealth.lastError}")
            }

            // 2. Tunnel engine: its thread must be alive, and apps' packets must turn into relay connections or relay
            //    traffic ([EngineStall]; an idle open connection no longer hides a stall).
            val bridge = socksBridge
            val full = profile?.tunnelMode == TunnelMode.FULL
            if (full && hevRunning && bridge != null) {
                val alive = TunnelNative.TProxyIsRunning()
                if (alive) engineDeadLogged = false
                if (!alive) {
                    if (!engineDeadLogged) log("tunnel engine stopped by itself")
                    engineDeadLogged = true
                    suspect = "$ENGINE_REASON stopped"
                } else {
                    val relayBytes = bridge.bytesUp.get() + bridge.bytesDown.get() + tailnetUp.get() + tailnetDown.get() + rules.up.get() + rules.down.get()
                    stall.tick(now, relayHealth.accepted.get(), relayBytes, hevLast.second,
                        relayHealth.udpOpen.get() > 0, judge = gate.isOpen)?.let { demand ->
                        log("tunnel engine: apps sent $demand B, nothing reached the relay")
                        suspect = "$ENGINE_REASON stalled"
                    }
                }
            } else if (full && !hevRunning && upstream != null && bridge != null && tun != null && now >= engineRetryAt) {
                // S1: the engine didn't start (or a rebuild couldn't start it): never green without it.
                val started = lock.withLock {
                    if (myGen != connGen || hevRunning) true
                    else runCatching { startHev() }.onFailure { log("tunnel engine start", it) }.isSuccess
                }
                if (myGen != connGen) return
                if (started) {
                    engineFails = 0
                    log("tunnel engine started")
                    if (TunnelState.status.value.phase == Phase.PROXY_DOWN && checkJob?.isActive != true) launchCheck(force = false)
                } else {
                    engineFails++
                    engineRetryAt = now + minOf(5_000L shl minOf(engineFails - 1, 4), 60_000L)
                    TunnelState.update { it.copy(phase = Phase.PROXY_DOWN, checking = false, message = ENGINE_DOWN_MESSAGE) }
                    if (engineFails % 4 == 0) {
                        log("tunnel engine didn't start $engineFails times, reconnecting")
                        reconnectAsync("$ENGINE_REASON failed to start")
                        return
                    }
                }
            }
            val stale = relayHealth.staleFakeIps.get()
            if (stale > staleSeen && now - staleLoggedAt > 60_000) {
                log("relay: ${stale - staleSeen} connection(s) to fake IPs the tunnel engine no longer knows")
                staleSeen = stale; staleLoggedAt = now
            }
            if (now - summaryAt > SUMMARY_MS) {
                summaryAt = now
                log("health: relay ${relayHealth.summary()}, open ${bridge?.openCount ?: 0}; engine ↓ ${hevLast.first} ↑ ${hevLast.second}" +
                    if (chainConfig != null) "; VPN handshakes $handshakes" else "")
                handshakes = 0
            }

            // 3. VPN: WireGuard re-handshakes every 2 minutes; an old handshake means the VPN path is dead.
            val chain = chainConfig
            if (chain != null && ChainEngine.running) {
                val hsAt = ChainEngine.handshakeAt()
                if (chainStartedAt != hsChainStart) { hsChainStart = chainStartedAt; lastHandshakeAt = 0; recentHandshakes.clear() }
                if (hsAt != null && hsAt != lastHandshakeAt) {
                    if (lastHandshakeAt != 0L) { handshakes++; recentHandshakes.addLast(now) }
                    lastHandshakeAt = hsAt
                }
                if (freshHandshake(hsAt)) lostVpn.reset()
                else if (hsAt != null || now - chainStartedAt > 20_000) suspect = VPN_LOST
                // WireGuard renews its handshake every 2 minutes. Much more often means another tunnel with the same
                // key (a Mullvad device shared with another phone profile or phone) is on this server: the server
                // talks to one of them at a time, so both keep losing their connections.
                while (recentHandshakes.isNotEmpty() && now - recentHandshakes.first() > KEY_CLASH_WINDOW_MS) recentHandshakes.removeFirst()
                if (recentHandshakes.size >= KEY_CLASH_HANDSHAKES) {
                    val secs = (now - recentHandshakes.first()) / 1000
                    recentHandshakes.clear()
                    if (container.nextVpnServer()) {
                        log("VPN: $KEY_CLASH_HANDSHAKES handshakes in $secs s, the key is in use on this server by another install: switching server")
                        repair(KEY_CLASH_REASON, force = true)
                        continue
                    } else if (!keyClashWarned) {
                        keyClashWarned = true
                        log("VPN: $KEY_CLASH_HANDSHAKES handshakes in $secs s, the key is in use on this server by another install; no other server to switch to")
                        TunnelState.update { it.copy(message = "Another phone or profile uses this VPN key on the same server, so connections keep dropping. Pick a different VPN server in one of them.") }
                    }
                }
                if (now - lastPing > 10_000) {
                    lastPing = now
                    val target = chain.dns.firstOrNull { !it.contains(':') } ?: chain.dns.firstOrNull()
                    val ms = target?.let { ChainEngine.ping(it) }
                    if (ms != null) TunnelState.update { it.copy(vpnPingMs = ms) }
                }
            }
            // The proxy's handshake time as the engine measures it (through the VPN when chained).
            ChainEngine.status().rttMs?.let { r -> proxyRtt = r.toDouble(); TunnelState.update { it.copy(proxyPingMs = r) } }

            // Blocked and no check running (it failed, or the proxy dropped mid-check): check again.
            if (!gate.isOpen && !waitingForUser && checkJob?.isActive != true && upstream != null &&
                TunnelState.status.value.phase == Phase.CONNECTED && now - lastCheckKick > 30_000
            ) {
                launchCheck(force = false)
            }

            // The exit can change under a session that keeps working (the provider moved or ended it): look now and then.
            if (now - lastIpLookAt > IP_LOOK_MS && ipLookDue(
                    connected = TunnelState.status.value.phase == Phase.CONNECTED && gate.isOpen,
                    checksOn = container.settings.current().recheckOnConnect,
                    // Also while the IP couldn't be checked at all (warn only lets traffic through then).
                    keepsIp = cleanIp == null || profile?.let { it.proxy && (it.sticky || it.isStatic) } == true,
                    checking = checkJob?.isActive == true,
                )
            ) startIpLook()

            // After one failed probe (S10) the next comes soon, not a whole interval later.
            val backoff = minOf(5_000L * (fails + 1), interval)
            val up = upstream
            if (up == null) {
                // Upstream never came up (e.g. no network / VPN down at connect): keep retrying, whatever the phase says.
                // Not while someone is building it right now.
                if (!lock.isLocked && now - lastProbe >= backoff) {
                    lastProbe = now; fails++
                    repair(RETRYING, force = true)
                }
                continue
            }
            if (suspect == null && now - lastProbe < (if (down || fails > 0) backoff else interval)) continue
            lastProbe = now
            val gen = gateGen
            val result = runCatching { ProxyProbe.run(up) }
            // Torn down or reconnected meanwhile: this loop's connection is gone, report nothing (S1).
            if (myGen != connGen) return
            // Rebuilt under the probe: its answer is about the old chain.
            if (up !== upstream) continue
            if (result.isSuccess) {
                val wasConfirming = fails > 0
                fails = 0; deadExitProbes = 0
                if (wasConfirming) TunnelState.update { if (it.message == CONFIRMING_MESSAGE) it.copy(message = null) else it }
                if (TunnelState.status.value.phase == Phase.PROXY_DOWN && engineReady()) {
                    TunnelState.update { it.copy(phase = Phase.CONNECTED, message = "Proxy reachable again") }
                    // Always: whatever made it fail may have changed the exit too.
                    if (checkJob?.isActive != true) launchCheck(force = false)
                }
                TunnelState.update { it.copy(latencyMs = result.getOrNull()) }
                // The probe itself may have renewed the handshake (the phone slept, or nothing used the VPN).
                if (suspect == VPN_LOST && freshHandshake(ChainEngine.handshakeAt())) suspect = null
                if (suspect != null) {
                    streakFrom = relayHealth.seq
                    repair(suspect)
                }
            } else {
                fails++
                val e = result.exceptionOrNull()!!
                deadExitProbes = if (exitNodeDead(e)) deadExitProbes + 1 else 0
                // Never for a kept IP (keepIp) or a static proxy (no session to switch).
                if (deadExitProbes >= DEAD_EXIT_PROBES && profile?.sticky == true && profile?.isStatic == false &&
                    !container.settings.current().ipLocked) {
                    // Repairs and reconnects reuse the same session, so they'd never get past a dead exit node.
                    log("exit node not answering (${e.message}), switching to a new session")
                    val id = Presets.newSessionId()
                    // Not switched (someone else changed the exit meanwhile): the next probe decides again.
                    if (switchSession(id, gen)) {
                        deadExitProbes = 0; fails = 0
                        TunnelState.update { if (it.sessionId == id) it.copy(message = "Exit IP stopped working — switched to a new one") else it }
                        launchCheck(force = false)
                    }
                    continue
                }
                if (fails == 1 && e !is ProxyAuthException && !down && suspect == null) {
                    // S10: one failed probe isn't an outage yet; say so and confirm in a few seconds.
                    log("health probe failed (${e.message}), confirming")
                    TunnelState.update { if (it.phase == Phase.CONNECTED && it.message == null) it.copy(message = CONFIRMING_MESSAGE) else it }
                }
                if (fails >= 2 || e is ProxyAuthException || down || suspect != null) {
                    if (!onProxyFailure(e)) continue // its teardown ends this loop
                    if (e !is ProxyAuthException && (fails % 3 == 0 || suspect != null)) {
                        // No handshake since the VPN was built: it's the VPN, even before the 20 s above are over.
                        val vpnDead = chain != null && !freshHandshake(ChainEngine.handshakeAt()) && now - chainStartedAt > 5_000
                        repair(suspect ?: if (vpnDead) VPN_LOST else "proxy unreachable", force = fails % 3 == 0)
                    }
                }
            }
        }
    }

    /** WireGuard renews its handshake every 2 minutes (wall-clock seconds, as the engine reports it). */
    private fun freshHandshake(at: Long?) = at != null && System.currentTimeMillis() / 1000 - at <= 200

    /**
     * Looks at the exit IP without showing or blocking anything. Two looks that agree on another IP than the checked one
     * start a real check (which closes the gate). A look that fails says nothing: the health probe covers that.
     */
    private fun startIpLook() {
        lastIpLookAt = SystemClock.elapsedRealtime()
        val up = upstream ?: return
        val port = httpProxy?.port ?: return
        val gen = gateGen
        ipLook?.cancel()
        ipLook = scope.launch {
            suspend fun look(): String? = try {
                container.reputation.exitIp(port).ip
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) { null }
            val first = look()
            if (first == null || first == cleanIp) return@launch
            delay(SECOND_LOOK_MS)
            val second = look()
            if (up !== upstream || gen != gateGen || checkJob?.isActive == true || !ipChanged(cleanIp, first, second)) return@launch
            log("the exit IP changed to $first by itself: checking it")
            launchCheck(force = false)
        }
    }

    /**
     * Verifies the proxy works, then exit IP + reputation. Apps' traffic stays blocked until an IP passes
     * (verdict below the rotate threshold). With auto-rotate on, keeps switching sticky sessions until one does.
     */
    private fun launchCheck(force: Boolean) {
        checkJob?.cancel()
        lastCheckKick = SystemClock.elapsedRealtime()
        lastIpLookAt = lastCheckKick
        checkJob = scope.launch {
            var attempt = 0
            // ISP proxies auto-rotate already tried in this check: each is tried once.
            val tried = mutableSetOf<String>()
            while (isActive) {
                val up = upstream ?: return@launch
                val port = httpProxy?.port ?: return@launch
                // A blockTraffic() by anyone else after this point makes this round's result stale (A7).
                var gen = gateGen
                // Rebuilt or blocked by someone else since: what this round found is about an exit that is gone. Whoever did
                // it checks again (else the health loop does).
                val stale = {
                    (!isActive || up !== upstream || gen != gateGen).also { old -> if (old && isActive) TunnelState.update { it.copy(checking = false) } }
                }
                TunnelState.update { it.copy(checking = true, rotationAttempt = attempt) }
                val latency = try {
                    ProxyProbe.run(up)
                } catch (e: Exception) {
                    if (stale()) return@launch
                    TunnelState.update { it.copy(checking = false) }
                    onProxyFailure(e)
                    return@launch
                }
                if (stale()) return@launch
                if (!engineReady()) {
                    // The proxy answers, but apps' packets reach nothing (hev didn't start): not connected, nothing
                    // opens. The health loop starts the engine again and checks after it.
                    TunnelState.update { it.copy(checking = false, phase = Phase.PROXY_DOWN, latencyMs = latency, message = ENGINE_DOWN_MESSAGE) }
                    return@launch
                }
                TunnelState.update {
                    if (it.phase == Phase.PROXY_DOWN) it.copy(phase = Phase.CONNECTED, message = null, latencyMs = latency) else it.copy(latencyMs = latency)
                }
                val s = container.settings.current()
                if (!s.recheckOnConnect && !force) {
                    // Checks are turned off: nothing to wait for.
                    if (!allowTraffic(null, gen)) { stale(); return@launch }
                    log("IP checks are off: traffic allowed")
                    TunnelState.update { it.copy(checking = false) }
                    return@launch
                }
                // Without a proxy nothing here can change the exit IP: traffic doesn't wait for the check, which only
                // warns (the chain works: the probe went through it).
                // What was built decides, not the live settings (a Re-check within the settings debounce, J4).
                val noProxy = profile?.proxy == false
                if (noProxy && !gate.isOpen) {
                    if (allowTraffic(null, gen)) log("no proxy in the chain: traffic allowed, checking the IP in the background")
                }
                val report = try {
                    val exit = container.reputation.exitIp(port)
                    if (stale()) return@launch
                    // New IP, or it changed under us (provider ended the session).
                    if (exit.ip != cleanIp && !noProxy) gen = blockTraffic()
                    TunnelState.update { it.copy(exitIp = exit.ip) }
                    container.reputation.check(exit.ip, force, fallbackProxyPort = port)
                } catch (e: Exception) {
                    // Torn down meanwhile (reconnect): this check is obsolete; its local proxy is gone.
                    if (stale()) return@launch
                    if (noProxy || warnOnly) {
                        if (!allowTraffic(null, gen)) { stale(); return@launch }
                        TunnelState.update { it.copy(checking = false, message = null, ipWarning = "Couldn't check the IP (${e.message})") }
                        return@launch
                    }
                    // Whatever the exit IP is now, it wasn't checked. The health loop tries again.
                    blockTraffic()
                    TunnelState.update { it.copy(checking = false, message = "Couldn't check the IP (${e.message}) — traffic blocked, retrying") }
                    return@launch
                }
                if (stale()) return@launch
                TunnelState.update { it.copy(report = report, checking = false) }
                val warn = warnOnly
                if (warn && (report.verdict == Verdict.UNKNOWN || report.verdict.severity >= s.rotateThreshold.severity)) {
                    // Warn only (or nothing here can change this exit's IP): traffic goes, with a warning.
                    if (!allowTraffic(report.ip, gen)) return@launch
                    val w = if (report.verdict == Verdict.UNKNOWN) "No reputation source answered" else "IP is ${verdictWord(report.verdict)}"
                    log("exit IP ${report.ip}: $w, warn only: traffic allowed")
                    TunnelState.update { it.copy(message = null, ipWarning = w) }
                    break
                }
                if (report.verdict == Verdict.UNKNOWN) {
                    TunnelState.update { it.copy(message = "No reputation source answered — traffic blocked, retrying") }
                    return@launch
                }

                val p = profile ?: return@launch
                if (report.verdict.severity < s.rotateThreshold.severity) {
                    if (!allowTraffic(report.ip, gen)) return@launch
                    log("exit IP ${report.ip} is ${verdictWord(report.verdict)}: traffic allowed")
                    TunnelState.update { it.copy(message = null, ipWarning = null) }
                    if (attempt > 0) notifyRotation("Found ${verdictWord(report.verdict)} IP ${report.ip} after $attempt rotation(s)")
                    break
                }
                if (stale()) return@launch
                gen = blockTraffic()
                val st = p.static
                st?.let { tried += it.id }
                // ISP proxies are often listed as hosting, which counts as suspicious.
                val hostingHint = if (st?.type == ProxyType.ISP && report.verdict == Verdict.SUSPICIOUS)
                    " ISP IPs are often listed as hosting: to use it anyway, set “Accept an IP only if it is” to Not bad in Settings → IP reputation." else ""
                if (s.ipLocked) {
                    waitingForUser = true
                    log("exit IP ${report.ip} is ${verdictWord(report.verdict)}, IP is kept: blocked until the user acts")
                    TunnelState.update {
                        it.copy(message = "IP is ${verdictWord(report.verdict)} — traffic blocked. This IP is kept (no automatic change); tap New IP to change it.$hostingHint")
                    }
                    break
                }
                val canRotate = when {
                    st == null -> p.sticky
                    st.type == ProxyType.MOBILE && st.rotateUrl.isNotBlank() -> true
                    else -> container.accounts.get(s.provider)?.proxies(st.type).orEmpty().any { it.id !in tried }
                }
                if (!s.autoRotate || !canRotate) {
                    waitingForUser = true
                    val why = if (st != null && s.autoRotate) "no other ${st.type.label} proxy left to try" else "auto-rotate off"
                    log("exit IP ${report.ip} is ${verdictWord(report.verdict)}, $why: blocked until New IP")
                    TunnelState.update {
                        it.copy(
                            message = if (st != null && s.autoRotate && attempt > 0) "None of your ${st.type.label} proxies passed — traffic blocked.$hostingHint"
                            else "IP is ${verdictWord(report.verdict)} — traffic blocked. Tap New IP.$hostingHint",
                        )
                    }
                    break
                }
                // No limit: keep rotating until an IP passes. After the first quick tries, pace them.
                if (attempt >= QUICK_ROTATIONS) {
                    if (attempt == QUICK_ROTATIONS) notifyRotation("No clean IP after $attempt tries — traffic blocked, still trying")
                    TunnelState.update { it.copy(message = "No clean IP after $attempt tries — traffic blocked, trying again shortly") }
                    delay(ROTATION_PAUSE_MS)
                }
                // Someone else changed the exit during the pause (New IP, a repair): theirs is checked, not replaced.
                if (stale()) return@launch
                attempt++
                val switched = when {
                    st == null -> switchSession(Presets.newSessionId(), gen)
                    st.type == ProxyType.MOBILE && st.rotateUrl.isNotBlank() -> rotateMobile(st)
                    else -> nextStatic(st, tried, gen)
                }
                if (!switched) break
            }
        }
    }

    private fun verdictWord(v: Verdict) = v.name.lowercase()

    // endregion

    // region notifications

    private fun goForeground(n: Notification) {
        val type = if (Build.VERSION.SDK_INT >= 34) ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE else 0
        ServiceCompat.startForeground(this, NOTIFICATION_ID, n, type)
    }

    private fun buildNotification(): Notification {
        val s = TunnelState.status.value
        if (s.phase == Phase.PAUSED) {
            val until = s.pausedUntil?.let { java.text.DateFormat.getTimeInstance(java.text.DateFormat.SHORT).format(java.util.Date(it)) }
            return NotificationCompat.Builder(this, App.CHANNEL_VPN)
                .setSmallIcon(R.drawable.ic_shield)
                .setContentTitle("Proxy paused" + (until?.let { " until $it" } ?: ""))
                .setContentText(if (lockdown()) "No internet: \"Block connections without VPN\" is on" else "Apps use this phone's own IP")
                .setOngoing(true)
                .setOnlyAlertOnce(true)
                .setSilent(true)
                .setContentIntent(PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE))
                .addAction(0, "Resume", servicePending(ACTION_UNPAUSE, 5))
                .addAction(unlockedAction("Disconnect", servicePending(ACTION_DISCONNECT, 2)))
                .build()
        }
        if (s.light) {
            val verdict = s.report?.verdict?.takeIf { it != Verdict.UNKNOWN }?.let(::verdictWord)
            return NotificationCompat.Builder(this, App.CHANNEL_VPN)
                .setSmallIcon(R.drawable.ic_shield)
                .setContentTitle(if (tailnetOn) "Direct · tailnet on" else "Direct")
                .setContentText(listOfNotNull(s.exitIp, verdict, if (tailnetOn) tailnetLine() else null).joinToString(" · "))
                .setOngoing(true)
                .setOnlyAlertOnce(true)
                .setSilent(true)
                .setContentIntent(PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE))
                .addAction(unlockedAction("Disconnect", servicePending(ACTION_DISCONNECT, 2)))
                .build()
        }
        if (s.phase == Phase.TAILNET_ONLY) {
            return NotificationCompat.Builder(this, App.CHANNEL_VPN)
                .setSmallIcon(R.drawable.ic_shield)
                .setContentTitle(if (lockdown()) "Tailnet on · no internet (Block connections without VPN)" else "Tailnet on · proxy off")
                .setContentText(s.message?.takeIf { it.startsWith("Tailnet:") } ?: tailnetLine())
                .setOngoing(true)
                .setOnlyAlertOnce(true)
                .setSilent(true)
                .setContentIntent(PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE))
                .addAction(0, "Connect proxy", servicePending(ACTION_CONNECT, 3))
                .addAction(unlockedAction("Turn off tailnet", servicePending(ACTION_TAILNET_OFF, 4)))
                .build()
        }
        val title = when (s.phase) {
            Phase.CONNECTED -> if (s.trafficBlocked) "Traffic blocked until a clean IP is found" else "Connected · ${s.profileName ?: ""}"
            Phase.CONNECTING -> "Connecting…"
            Phase.ROTATING -> "Getting a new IP…"
            Phase.PROXY_DOWN -> if (s.direct) "Proxy unreachable — apps go direct" else "Proxy unreachable — traffic blocked"
            else -> "ResProxy"
        }
        val verdict = s.report?.verdict?.takeIf { it != Verdict.UNKNOWN }?.let(::verdictWord)
        val text = buildString {
            s.exitIp?.let { append(it) }
            verdict?.let { append(" · ").append(it) }
            if (s.phase == Phase.CONNECTED) append(" · ↓ ${formatBytes(s.downBps)}/s ↑ ${formatBytes(s.upBps)}/s")
        }.trim(' ', '·')
        return NotificationCompat.Builder(this, App.CHANNEL_VPN)
            .setSmallIcon(R.drawable.ic_shield)
            .setContentTitle(title)
            .setContentText(text)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setSilent(true)
            .setContentIntent(PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE))
            .apply {
                // A kept IP is only changed after the app's two confirmations: open the app instead.
                if (ipLocked) {
                    addAction(0, "New IP…", PendingIntent.getActivity(this@ProxyVpnService, 3,
                        Intent(this@ProxyVpnService, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE))
                } else {
                    addAction(unlockedAction("New IP", servicePending(ACTION_ROTATE, 1)))
                }
            }
            .addAction(unlockedAction("Disconnect", servicePending(ACTION_DISCONNECT, 2)))
            .build()
    }

    /** An action that needs the phone unlocked (J2: Disconnect from the lock screen turned the protection off). */
    private fun unlockedAction(title: String, pi: PendingIntent) =
        NotificationCompat.Action.Builder(0, title, pi).setAuthenticationRequired(true).build()

    private fun servicePending(action: String, code: Int) = PendingIntent.getService(
        this, code, Intent(this, ProxyVpnService::class.java).setAction(action), PendingIntent.FLAG_IMMUTABLE
    )

    private fun notifyRotation(text: String) {
        val n = NotificationCompat.Builder(this, App.CHANNEL_ALERTS)
            .setSmallIcon(R.drawable.ic_shield)
            .setContentTitle("IP reputation")
            .setContentText(text)
            .setAutoCancel(true)
            .build()
        getSystemService(NotificationManager::class.java).notify(ALERT_ID, n)
    }

    // endregion

    companion object {
        /** A service instance exists in this process; it keeps itself running (see `supervise`). */
        @Volatile var alive = false
            private set
        const val ACTION_CONNECT = "dev.resproxy.CONNECT"
        const val ACTION_DISCONNECT = "dev.resproxy.DISCONNECT"
        const val ACTION_ROTATE = "dev.resproxy.ROTATE"
        const val ACTION_APPLY_LOCATION = "dev.resproxy.APPLY_LOCATION"
        const val ACTION_RECHECK = "dev.resproxy.RECHECK"
        const val ACTION_RESTART = "dev.resproxy.RESTART"
        /** Start whatever the user has on (proxy, or only the tailnet); never turns the proxy on by itself. */
        const val ACTION_RESUME = "dev.resproxy.RESUME"
        const val ACTION_TAILNET_OFF = "dev.resproxy.TAILNET_OFF"
        const val ACTION_PAUSE = "dev.resproxy.PAUSE"
        const val ACTION_UNPAUSE = "dev.resproxy.UNPAUSE"
        /** The pause's alarm: its end time came (the service's own timer may have slept through it). */
        const val ACTION_PAUSE_OVER = "dev.resproxy.PAUSE_OVER"
        const val EXTRA_MINUTES = "minutes"
        private const val LOCKDOWN_MESSAGE =
            "\"Block connections without VPN\" is on in Android settings, so with the proxy off only the tailnet works"
        private const val NOTIFICATION_ID = 1
        private const val ALERT_ID = 2
        private const val TAG = "ResProxy"
        private const val TICK_MS = 5_000L
        private const val SUPERVISE_TICK_MS = 5_000L
        /** Rotations in a row without a pause; after that one every [ROTATION_PAUSE_MS]. */
        private const val QUICK_ROTATIONS = 10
        private const val ROTATION_PAUSE_MS = 20_000L
        /** After a mobile proxy's change-IP link: the modem needs a moment to get a new IP from the carrier. */
        private const val MOBILE_ROTATE_WAIT_MS = 15_000L
        /** Probes in a row where the proxy answered but couldn't reach the target: the sticky exit node is gone. */
        private const val DEAD_EXIT_PROBES = 2
        /** Repair reasons starting with this restart hev itself; all other repairs leave it (and its DNS table) alone. */
        private const val SUMMARY_MS = 15 * 60_000L
        /** This many handshake renewals within the window (normally one per 2 minutes) means the key is shared. */
        private const val KEY_CLASH_HANDSHAKES = 3
        private const val KEY_CLASH_WINDOW_MS = 130_000L
        private const val KEY_CLASH_REASON = "VPN server was shared with another profile"
        private const val ENGINE_REASON = "tunnel engine"
        private const val ENGINE_DOWN_MESSAGE = "Tunnel engine isn't running — traffic blocked, retrying"
        /** S10: one failed periodic probe; a second one, soon, decides. */
        private const val CONFIRMING_MESSAGE = "A connection check failed — checking again"
        private const val LIGHT_RECHECK_MS = 30 * 60_000L
        private const val RETRYING = "retrying"
        /** Starts with "VPN": such repairs also ask Mullvad whether this install's device still exists. */
        private const val VPN_LOST = "VPN handshake lost"
        /** How long an exit node may take to carry traffic. */
        private const val EXIT_WAIT_MS = 25_000L
        private const val IP_LOOK_MS = 5 * 60_000L
        private const val SECOND_LOOK_MS = 3_000L
        private const val WATCH_RETRY_MS = 10_000L
        /** An elapsed time that is long ago, also right after boot. */
        private const val NEVER = Long.MIN_VALUE / 2
    }
}

/**
 * What the running tunnel was built from. A change while connected rebuilds the affected part: [tun] reconnects, [chain]
 * (which hops, VPN, exit node, DNS) and [upstream] (the proxy, its place and login) rebuild, [check] checks the IP again.
 * Only what was really built may be recorded, else the change is never applied.
 */
internal data class TunnelKeys(val tun: String, val chain: String, val upstream: String, val check: String = "")

internal fun tunKey(s: AppSettings, lockdown: Boolean) =
    s.connection.let { listOf(it.tunnelMode, it.splitMode, it.apps.sorted(), s.bypassLan, lockdown).toString() }

/** [vpn]: the VPN hop's config or account, "" without one. */
internal fun chainKey(s: AppSettings, vpn: String) =
    listOf(s.chain.id, s.chain.hops.map { it.kind + it.exitNode }, s.chainEnabled, s.vpnExit, vpn, s.dnsAddresses(s.chain)).toString()

/** The hops [built] are the chain's ([want]), none missing: a chain never runs without its VPN or exit node. */
internal fun sameHops(want: List<HopKind?>, built: List<HopKind>) = want.size == built.size && want.toSet() == built.toSet()

/** A failed connect has to block traffic with a TUN of its own ([direct]: what was connected captures none anyway). */
internal fun needsHold(tunHeld: Boolean, blocking: Boolean, direct: Boolean, alive: Boolean) = !tunHeld && blocking && !direct && alive

/** Phase after a mobile proxy's IP change: back to PROXY_DOWN if it was (the check decides), else CONNECTED. */
internal fun afterRotating(before: Phase) = if (before == Phase.PROXY_DOWN) Phase.PROXY_DOWN else Phase.CONNECTED

internal fun ipLookDue(connected: Boolean, checksOn: Boolean, keepsIp: Boolean, checking: Boolean) = connected && checksOn && keepsIp && !checking

/** Two looks in a row agree on another IP than [known] (one answer can be a glitch, or a proxy that changes IPs each time). */
internal fun ipChanged(known: String?, first: String?, second: String?) = first != null && first == second && first != known

/** VPN repairs with no fresh handshake in between: after [REPAIRS] of them the next one should use another server. */
internal class LostVpn {
    private var repairs = 0

    fun reset() { repairs = 0 }

    /** Called before each such repair; true: try another server with this one. */
    fun tryAnother(): Boolean {
        val another = repairs >= REPAIRS
        repairs = if (another) 1 else repairs + 1
        return another
    }

    companion object { const val REPAIRS = 2 }
}
