package dev.resproxy.vpn

import dev.resproxy.data.tailnetOffEverywhere
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.core.app.NotificationCompat
import dev.resproxy.App
import dev.resproxy.MainActivity
import dev.resproxy.R
import dev.resproxy.data.ChainShare
import dev.resproxy.net.TailnetShare
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import dev.resproxy.data.DiagLog
import dev.resproxy.data.SettingsRepository
import dev.resproxy.data.TailnetRepository
import dev.resproxy.data.TailnetSettings
import dev.resproxy.net.Tailnet
import dev.resproxy.net.TailnetRoute
import dev.resproxy.net.TailnetStatus
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.FlowPreview
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.debounce
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.io.File

/** What the UI shows about the tailnet. */
data class TailnetUi(
    val enabled: Boolean = false,
    /** The node runs (it may still need a login). */
    val running: Boolean = false,
    val status: TailnetStatus? = null,
    val error: String? = null,
)

/**
 * Runs this install's tailnet node while the tailnet is turned on, whether the proxy is on or off (the service runs
 * whenever either is on). Its lifecycle is separate from the proxy tunnel's: repairs, reconnects, rotations, switching
 * the proxy on or off and the kill switch never touch it, and a tailnet problem never fails the tunnel. The service
 * [bind]s it on create and [unbindNow]s it on destroy.
 */
class TailnetController(
    private val context: Context,
    private val settings: SettingsRepository,
    private val secrets: TailnetRepository,
) {
    private val _ui = MutableStateFlow(TailnetUi())
    val ui: StateFlow<TailnetUi> = _ui.asStateFlow()

    /**
     * This phone's name in the tailnet once it has joined (it ran logged in at least once), else null: the Tailnet page
     * shows the setup (auth key or browser sign-in) until then. Kept in a local file, cleared by [logout]; not a setting,
     * so not in backups (another install has its own node).
     */
    private val joinedFile: File get() = File(context.filesDir, "tailnet_joined")
    private val _joined = MutableStateFlow(runCatching { joinedFile.readText().trim().ifEmpty { null } }.getOrNull())
    val joined: StateFlow<String?> = _joined.asStateFlow()

    private fun markJoined(name: String) {
        if (_joined.value == name) return
        runCatching { joinedFile.writeText(name) }
        _joined.value = name
    }

    /**
     * Subnet routes the TUN should carry (accepted routes other devices advertise, e.g. a home LAN). Remembered in
     * `files/tailnet_routes` so a TUN built before the node runs already has them; empty while routes aren't accepted.
     */
    private val routesFile: File get() = File(context.filesDir, "tailnet_routes")
    private val _routes = MutableStateFlow(
        runCatching { routesFile.readLines().map { it.trim() }.filter { it.isNotEmpty() } }.getOrDefault(emptyList())
    )
    val routes: StateFlow<List<String>> = _routes.asStateFlow()
    @Volatile private var acceptRoutes = true

    /** The routes for a TUN being built now: none while the tailnet or routes are off. */
    fun tunRoutes(): List<String> = if (enabled && acceptRoutes) _routes.value else emptyList()

    private fun setRoutes(r: List<String>) {
        if (r == _routes.value) return
        runCatching { if (r.isEmpty()) routesFile.delete() else routesFile.writeText(r.joinToString("\n")) }
        _routes.value = r
        DiagLog.log("tailnet: subnet routes " + r.ifEmpty { listOf("none") }.joinToString(", "))
    }

    private val lock = Mutex()
    private var job: Job? = null
    /**
     * The exit node the service wants (an EXIT hop of the chain it runs; "" = none). Only this node's own setting: re-applied
     * whenever the node (re)starts, cleared when the service tears down or runs without an exit node.
     */
    @Volatile private var desiredExit = ""
    /** The node started or the network switched: the status is polled fast for a while after (routes, DNS). */
    @Volatile private var fastSince = 0L
    private var netCallback: ConnectivityManager.NetworkCallback? = null
    @Volatile private var enabled = false

    val dir: File get() = File(context.filesDir, "tailnet")
    /**
     * Exists while a node is starting (and its first minute). A Go panic inside tsnet takes the whole process down, VPN
     * included; if the process died with this file present, the next start leaves the tailnet off instead of crashing
     * again and again (on stays on for the tunnel).
     */
    private val startingMarker: File get() = File(context.filesDir, "tailnet_starting")
    private var settleJob: Job? = null
    private var crashChecked = false

    /**
     * The names the node last had in this process (MagicDNS suffix, device short names), so the relays refuse them
     * while it is down instead of sending them to the proxy or the LAN (A10).
     */
    @Volatile private var down: Tailnet.Down = Tailnet.Down.EMPTY
    private var downKey: Pair<String, Set<String>>? = null

    /** For the relays: the tailnet route while the tailnet is on (fail-fast while it isn't running), else null. */
    fun route(): TailnetRoute? = when {
        !enabled -> null
        Tailnet.running -> Tailnet
        else -> down
    }

    private fun rememberNames(st: dev.resproxy.net.TailnetStatus) {
        val suffix = st.magicDnsSuffix.ifEmpty { st.dnsName.substringAfter('.', "") }
        val names = st.peers.filter { !it.mullvad }.map { it.shortName }.filter { it.isNotEmpty() }.toSet()
        if (suffix.isEmpty() && names.isEmpty()) return
        val key = suffix to names
        if (key == downKey) return
        downKey = key
        down = Tailnet.Down(suffix, names)
    }

    /** What the node is (re)started from: a change restarts it. */
    private data class Spec(val s: TailnetSettings, val authKey: String)

    @OptIn(FlowPreview::class)
    fun bind(scope: CoroutineScope) {
        if (job?.isActive == true) return
        job = scope.launch {
            launch { pollStatus() }
            // The config-push window (Backup & transfer → Accept configs): the node's listener follows it.
            launch { push.until.collect { applyPushWindow() } }
            launch { ControlRpc(context).run() }
            // Debounced: text fields save as you type, and every change of the spec restarts the node.
            combine(settings.settings, secrets.current) { s, k -> Spec(s.tailnet, k.authKey) }
                .distinctUntilChanged()
                .debounce(1500)
                .collect { spec ->
                    // A tailnet problem must never reach the service's crash handler (which reconnects the tunnel).
                    try {
                        apply(spec)
                    } catch (e: kotlinx.coroutines.CancellationException) {
                        throw e
                    } catch (e: Exception) {
                        DiagLog.log("tailnet: couldn't start", e)
                        _ui.update { it.copy(running = Tailnet.running, error = e.message ?: e.javaClass.simpleName) }
                    }
                }
        }
    }

    /** The service is being destroyed (no suspending there). */
    fun unbindNow() {
        job?.cancel()
        job = null
        enabled = false
        stopLocked()
        _ui.update { it.copy(running = false, status = null) }
    }

    private suspend fun apply(spec: Spec) = lock.withLock {
        val run = spec.s.enabled
        enabled = run
        acceptRoutes = spec.s.acceptRoutes
        if (!run || !spec.s.acceptRoutes) setRoutes(emptyList())
        stopLocked()
        _ui.update { TailnetUi(enabled = spec.s.enabled) }
        if (!run) {
            // Turned off: a marker left from earlier is stale, and turning it on again should just try.
            if (!spec.s.enabled) { startingMarker.delete(); crashChecked = true }
            return@withLock
        }
        if (!Tailnet.available) {
            _ui.update { it.copy(error = "This build has no tailnet support") }
            return@withLock
        }
        if (!crashChecked) {
            crashChecked = true
            if (startingMarker.exists() && lastExitWasCrash()) {
                startingMarker.delete()
                DiagLog.log("tailnet: the app stopped while the tailnet was starting last time; leaving it off")
                _ui.update { it.copy(error = "The tailnet stopped the app when it last started, so it stays off. Turn it off and on to try again.") }
                return@withLock
            }
        }
        registerNetworkCallback()
        Tailnet.reportInterfaces(TUN_ADDRESSES)
        Tailnet.setDefaultInterface(underlyingInterface())
        val host = spec.s.hostname.trim().ifEmpty { defaultHostname() }
        runCatching { startingMarker.writeText(System.currentTimeMillis().toString()) }
        val err = Tailnet.start(
            dir = dir.absolutePath,
            hostname = host,
            authKey = spec.authKey,
            controlUrl = spec.s.controlUrl.trim(),
            stateKeyHex = secrets.stateKey(),
            localAddr = if (spec.s.acceptInbound) HevConfig.TUN_V4 else "",
            loopbackPorts = spec.s.loopbackPorts,
            acceptRoutes = spec.s.acceptRoutes,
        )
        if (err != null) {
            startingMarker.delete()
            DiagLog.log("tailnet: start failed: $err")
            _ui.update { it.copy(error = err) }
        } else {
            settleJob?.cancel()
            settleJob = job?.let { j -> CoroutineScope(j).launch { delay(SETTLE_MS); startingMarker.delete() } }
            fastSince = System.currentTimeMillis()
            DiagLog.log("tailnet: started as $host (" + (spec.s.controlUrl.trim().ifEmpty { "Tailscale" }) + ")")
            // The pref lives in the node's state: a node that ran with an exit node before keeps it unless told otherwise.
            Tailnet.setExitNode(desiredExit)?.let { DiagLog.log("tailnet: exit node ${desiredExit.ifEmpty { "none" }}: $it") }
            applyPushWindowLocked()
            _ui.update { it.copy(running = true, error = null) }
        }
    }

    /**
     * Makes [id] this node's exit node ("" = none), now if the node runs and again whenever it restarts. Returns an error
     * message when the node runs and refused it.
     */
    suspend fun useExit(id: String): String? = lock.withLock {
        val changed = id != desiredExit
        desiredExit = id
        if (!Tailnet.running) return@withLock null
        val err = Tailnet.setExitNode(id)
        if (changed || err != null) DiagLog.log("tailnet: exit node " + id.ifEmpty { "none" } + (err?.let { ": $it" } ?: ""))
        err
    }

    /** Waits up to [timeoutMs] for internet traffic to go through exit node [id]; false when it doesn't. */
    suspend fun waitExit(id: String, timeoutMs: Long = EXIT_WAIT_MS): Boolean {
        val until = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < until) {
            if (desiredExit != id) return false
            if (Tailnet.running && Tailnet.exitReady()) return true
            delay(500)
        }
        return false
    }

    private val push get() = (context.applicationContext as App).container.push

    private suspend fun applyPushWindow() = lock.withLock { applyPushWindowLocked() }

    private fun applyPushWindowLocked() {
        if (!Tailnet.running) return
        val until = push.until.value
        Tailnet.acceptPushes(until, push.deviceName())?.let { DiagLog.log("tailnet: push window: $it") }
    }

    /** Exit nodes this node can use (throws with the reason). */
    fun exitNodes() = Tailnet.exitNodes()

    private fun stopLocked() {
        settleJob?.cancel()
        settleJob = null
        if (Tailnet.running) {
            // Only a node that ran clears the marker: one left by a crashed process must survive until the check.
            startingMarker.delete()
            Tailnet.stop()
            DiagLog.log("tailnet: stopped")
        }
        unregisterNetworkCallback()
    }

    /**
     * Removes this device from the tailnet (when the node is running, so the control server hears it), turns the tailnet
     * off and forgets the node and the auth key. Without a running node, only the local state goes: the device stays
     * listed in the admin console until removed there.
     */
    suspend fun logout(): String? {
        val err = lock.withLock {
            val e = if (Tailnet.running) Tailnet.logout() else null
            stopLocked()
            e
        }
        // The RPC's pairings live in the node's directory and go with it: switch the RPC off too.
        settings.update { it.tailnetOffEverywhere().let { s -> s.copy(tailnet = s.tailnet.copy(controlRpc = false)) } }
        lock.withLock {
            dir.deleteRecursively()
            secrets.clear()
            joinedFile.delete()
            _joined.value = null
            setRoutes(emptyList())
            _ui.update { TailnetUi() }
        }
        DiagLog.log("tailnet: logged out" + (err?.let { " ($it)" } ?: ""))
        return err
    }

    /** The previous process ended in a crash (Java or native), not e.g. a low-memory kill or an update. */
    private fun lastExitWasCrash(): Boolean {
        if (Build.VERSION.SDK_INT < 30) return true
        val am = context.getSystemService(android.app.ActivityManager::class.java) ?: return true
        val last = runCatching { am.getHistoricalProcessExitReasons(null, 0, 1).firstOrNull() }.getOrNull() ?: return true
        return last.reason == android.app.ApplicationExitInfo.REASON_CRASH_NATIVE ||
            last.reason == android.app.ApplicationExitInfo.REASON_CRASH
    }

    private var shareSeq = 0

    /** A chain from another device: a notification that opens the Import preview (nothing is saved without the user). */
    private fun received(sh: TailnetShare) {
        val name = ChainShare.parse(sh.text)?.chain?.name?.ifEmpty { null }
        DiagLog.log("tailnet: ${sh.from} sent a chain" + (name?.let { " (“$it”)" } ?: ""))
        val open = Intent(Intent.ACTION_VIEW, Uri.parse(sh.text), context, MainActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
        // A new id per chain (arrival time + a counter, so also across restarts): one never replaces another's link.
        val id = 100_000 + ((sh.at + shareSeq++) % 1_000_000).toInt()
        val n = NotificationCompat.Builder(context, App.CHANNEL_SHARES)
            .setSmallIcon(R.drawable.ic_shield)
            .setContentTitle("${sh.from} sent a chain")
            .setContentText((name?.let { "“$it”: " } ?: "") + "tap to look at it and save it")
            .setAutoCancel(true)
            .setContentIntent(PendingIntent.getActivity(context, id, open, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT))
            .build()
        val nm = context.getSystemService(NotificationManager::class.java)
        // Notifications off: it waits for the Import page instead (shown the next time the app is open).
        if (!nm.areNotificationsEnabled()) dev.resproxy.ui.IncomingImport.text.value = sh.text
        else runCatching { nm.notify(id, n) }
    }

    private suspend fun pollStatus() {
        var last: String? = null
        var summaryAt = System.currentTimeMillis()
        while (kotlinx.coroutines.currentCoroutineContext().isActive) {
            val st = if (Tailnet.running) runCatching { Tailnet.status() }.getOrNull() else null
            if (st != null) _ui.update { it.copy(status = st, running = true) }
            if (st != null) rememberNames(st)
            if (st != null && st.inbox > 0) Tailnet.takeShares().forEach(::received)
            if (st != null && st.pushes > 0) push.takeTailnet()
            if (st != null && st.running) {
                markJoined(st.dnsName.substringBefore('.').ifEmpty { st.ips.firstOrNull() ?: "this phone" })
                if (enabled && acceptRoutes) setRoutes(st.routes)
            }
            val word = st?.let { s -> s.state + (s.ips.firstOrNull()?.let { " $it" } ?: "") }
            if (word != null && word != last) {
                DiagLog.log("tailnet: $word, ${st.peers.size} device(s)" + (st.error.takeIf { it.isNotEmpty() }?.let { "; $it" } ?: ""))
                last = word
            }
            val now = System.currentTimeMillis()
            if (st != null && now - summaryAt > SUMMARY_MS) {
                summaryAt = now
                DiagLog.log("tailnet: ${st.state}, ${st.peers.count { it.online }}/${st.peers.size} devices online, " +
                    "connections in ${st.inboundConns} out ${st.outboundConns}")
            }
            // A restarted node says "running" at once (saved state), before control sent any device: fast until the
            // first devices arrive (at most 30 s after a start or a network switch), so routes reach the TUN within a
            // second. Each poll serialises every peer: not faster than that, and not for longer.
            val fast = st?.running != true || (st.peers.isEmpty() && System.currentTimeMillis() - fastSince < 30_000)
            delay(if (fast) 700 else 5_000)
        }
    }

    /** The default network's interface (wlan0, rmnet…): the app is outside its own VPN, so this is the real one. */
    private fun underlyingInterface(): String? = runCatching {
        val cm = context.getSystemService(ConnectivityManager::class.java)
        val n = cm.activeNetwork ?: return@runCatching null
        if (cm.getNetworkCapabilities(n)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true) null
        else cm.getLinkProperties(n)?.interfaceName
    }.getOrNull()

    /** tsnet's own network monitor polls slowly on Android; tell it about switches right away. */
    private fun registerNetworkCallback() {
        if (netCallback != null) return
        val cm = context.getSystemService(ConnectivityManager::class.java)
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        val cb = object : ConnectivityManager.NetworkCallback() {
            private fun changed() {
                Tailnet.reportInterfaces(TUN_ADDRESSES)
                Tailnet.setDefaultInterface(underlyingInterface())
                Tailnet.networkChanged()
                fastSince = System.currentTimeMillis()
            }
            override fun onAvailable(network: Network) = changed()
            override fun onLost(network: Network) = changed()
            override fun onLinkPropertiesChanged(network: Network, lp: LinkProperties) = changed()
        }
        runCatching { cm.registerNetworkCallback(request, cb) }
            .onSuccess { netCallback = cb }
            .onFailure { DiagLog.log("tailnet: network callback", it) }
    }

    private fun unregisterNetworkCallback() {
        netCallback?.let { cb -> runCatching { context.getSystemService(ConnectivityManager::class.java).unregisterNetworkCallback(cb) } }
        netCallback = null
    }

    companion object {
        private const val SUMMARY_MS = 15 * 60_000L
        /** A node that ran this long without taking the app down is considered fine. */
        private const val SETTLE_MS = 60_000L
        private const val EXIT_WAIT_MS = 25_000L
        private val TUN_ADDRESSES = setOf(HevConfig.TUN_V4, HevConfig.TUN_V6)

        /** `resproxy-<model>`, plus the Android user on secondary users, so every profile is its own device. */
        fun defaultHostname(model: String = Build.MODEL ?: "android", userId: Int = android.os.Process.myUserHandle().hashCode()): String {
            val base = "resproxy-" + model.lowercase().replace(Regex("[^a-z0-9]+"), "-").trim('-').ifEmpty { "android" }
            return (if (userId != 0) "$base-u$userId" else base).take(63).trimEnd('-')
        }
    }
}
