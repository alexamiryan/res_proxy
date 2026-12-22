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
import kotlinx.coroutines.runBlocking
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

    /**
     * The tailnet settings as last seen while bound: set before the debounce that (re)starts the node, so the relays and
     * a TUN being built don't take the tailnet for off meanwhile. Null = not seen yet.
     */
    @Volatile private var wanted: TailnetSettings? = null
    private val bound: Boolean get() = job?.isActive == true

    /**
     * [wanted], read now when the first settings haven't come through yet (the service connects as soon as it is
     * created; a TUN without the remembered routes was rebuilt 3 s later). The service has read them itself by then.
     */
    private fun wantedNow(): TailnetSettings? = when {
        !bound -> null
        else -> wanted ?: runCatching { runBlocking { settings.current().tailnet } }.getOrNull()
    }

    /** The routes for a TUN being built now: none while the tailnet or routes are off. */
    fun tunRoutes(): List<String> = if (wantedNow()?.let { it.enabled && it.acceptRoutes } == true) _routes.value else emptyList()

    private fun setRoutes(r: List<String>) {
        if (r == _routes.value) return
        runCatching { if (r.isEmpty()) routesFile.delete() else routesFile.writeText(r.joinToString("\n")) }
        _routes.value = r
        DiagLog.log("tailnet: subnet routes " + r.ifEmpty { listOf("none") }.joinToString(", "))
    }

    private val lock = Mutex()
    @Volatile private var job: Job? = null
    /**
     * The exit node the service wants (an EXIT hop of the chain it runs; "" = none). Only this node's own setting: re-applied
     * whenever the node (re)starts, cleared when the service tears down or runs without an exit node.
     */
    @Volatile private var desiredExit = ""
    /** The node started or the network switched: the status is polled fast for a while after (routes, DNS). */
    @Volatile private var fastSince = 0L
    private var netCallback: ConnectivityManager.NetworkCallback? = null

    val dir: File get() = File(context.filesDir, "tailnet")
    /**
     * Exists while a node is starting (and its first minute). A Go panic inside tsnet takes the whole process down, VPN
     * included; if the process died with this file present, the next start leaves the tailnet off instead of crashing
     * again and again (on stays on for the tunnel).
     */
    private val startingMarker: File get() = File(context.filesDir, "tailnet_starting")
    private var settleJob: Job? = null
    private var crashChecked = false

    /** A start that failed is tried again by this job (only touched with [lock] held). */
    private var retryJob: Job? = null
    private val backoff = StartBackoff()
    private val dials = DialWatch()
    /** The default network when the callback was last heard, to tell a switch from other changes. */
    @Volatile private var lastNet: Network? = null

    /**
     * The names the node last had (MagicDNS suffix, device short names), so the relays refuse them while it is down or
     * doesn't know its devices yet, instead of sending them to the proxy or the LAN (A10). Kept in `files/tailnet_names`
     * across restarts, like the routes.
     */
    private val namesFile: File get() = File(context.filesDir, "tailnet_names")
    @Volatile private var lastNames: TailnetNames = runCatching { TailnetNames.parse(namesFile.readText()) }.getOrDefault(TailnetNames())
        set(v) { field = v; down = v.down() }
    @Volatile private var down: Tailnet.Down = lastNames.down()

    /** For the relays: the tailnet route while the tailnet is on (names it can't resolve yet are refused), else null. */
    fun route(): TailnetRoute? = when {
        wantedNow()?.enabled != true -> null
        Tailnet.running -> Tailnet.Running(Tailnet, down)
        else -> down
    }

    private fun rememberNames(st: TailnetStatus) {
        val next = lastNames.next(st)
        if (next == lastNames) return
        lastNames = next
        runCatching { namesFile.writeText(next.text()) }
    }

    /** What the node is (re)started from: a change restarts it. */
    private data class Spec(val s: TailnetSettings, val authKey: String?)
    /** What was applied last (with [lock] held). */
    private var spec: Spec? = null

    @OptIn(FlowPreview::class)
    fun bind(scope: CoroutineScope) {
        if (job?.isActive == true) return
        job = scope.launch {
            launch { pollStatus() }
            // The config-push window (Backup & transfer → Accept configs): the node's listener follows it.
            launch { push.until.collect { applyPushWindow() } }
            launch { ControlRpc(context).run() }
            var key: String? = null
            // Debounced: text fields save as you type, and every change of the spec restarts the node.
            combine(settings.settings, secrets.authKey) { s, k ->
                wanted = s.tailnet
                // A key that can't be read just now isn't a change (null at the start: read again by the start itself).
                if (k != null) key = k
                Spec(s.tailnet, key)
            }
                .distinctUntilChanged()
                .debounce(1500)
                .collect { spec -> apply(spec) }
        }
    }

    /** The service is being destroyed (no suspending there). */
    fun unbindNow() {
        job?.cancel()
        job = null
        wanted = null
        // A start in progress can't be interrupted: it finds its job cancelled and stops the node itself (F9).
        stopLocked()
        _ui.update { it.copy(running = false, status = null) }
    }

    /** The settings changed: the node starts, restarts or stops to match. */
    private suspend fun apply(next: Spec) = lock.withLock {
        spec = next
        retryJob?.cancel()
        retryJob = null
        restartLocked(next)
    }

    /** Starts the node again [afterMs] from now, unless the settings change first. With [lock] held. */
    private fun scheduleRetry(afterMs: Long) {
        retryJob?.cancel()
        val j = job ?: return
        retryJob = CoroutineScope(j).launch {
            delay(afterMs)
            lock.withLock {
                // Replaced while it waited for the lock.
                if (retryJob !== coroutineContext[Job]) return@withLock
                retryJob = null
                val s = spec ?: return@withLock
                if (Tailnet.running) return@withLock
                DiagLog.log("tailnet: trying to start again")
                restartLocked(s)
            }
        }
    }

    /** Never throws (but for cancellation): a tailnet problem must not reach the service's crash handler. */
    private suspend fun restartLocked(spec: Spec) {
        val run = spec.s.enabled
        if (!run || !spec.s.acceptRoutes) setRoutes(emptyList())
        stopLocked()
        _ui.update { TailnetUi(enabled = spec.s.enabled) }
        if (!run) {
            // Turned off: a marker left from earlier is stale, and turning it on again should just try.
            startingMarker.delete()
            crashChecked = true
            backoff.reset()
            return
        }
        if (!Tailnet.available) {
            _ui.update { it.copy(error = "This build has no tailnet support") }
            return
        }
        if (!crashChecked) {
            crashChecked = true
            if (startingMarker.exists() && lastExitWasCrash()) {
                startingMarker.delete()
                DiagLog.log("tailnet: the app stopped while the tailnet was starting last time; leaving it off")
                _ui.update { it.copy(error = "The tailnet stopped the app when it last started, so it stays off. Turn it off and on to try again.") }
                return
            }
        }
        val host = spec.s.hostname.trim().ifEmpty { defaultHostname() }
        val err = try {
            registerNetworkCallback()
            Tailnet.reportInterfaces(TUN_ADDRESSES)
            Tailnet.setDefaultInterface(underlyingInterface())
            // Throw while the Keystore can't be read: tried again, never a new state key.
            val authKey = spec.authKey ?: secrets.get().authKey
            val stateKey = secrets.stateKey()
            runCatching { startingMarker.writeText(System.currentTimeMillis().toString()) }
            Tailnet.start(
                dir = dir.absolutePath,
                hostname = host,
                authKey = authKey,
                controlUrl = spec.s.controlUrl.trim(),
                stateKeyHex = stateKey,
                localAddr = if (spec.s.acceptInbound) HevConfig.TUN_V4 else "",
                loopbackPorts = spec.s.loopbackPorts,
                acceptRoutes = spec.s.acceptRoutes,
            )
        } catch (e: kotlinx.coroutines.CancellationException) {
            stopLocked()
            throw e
        } catch (e: Exception) {
            e.message ?: e.javaClass.simpleName
        }
        if (!kotlinx.coroutines.currentCoroutineContext().isActive) {
            // unbindNow() came while the node was starting, and had nothing to stop yet (F9).
            startingMarker.delete()
            stopLocked()
            return
        }
        if (err != null) {
            startingMarker.delete()
            val wait = backoff.next()
            DiagLog.log("tailnet: start failed: $err; trying again in ${wait / 1000} s")
            _ui.update { it.copy(error = "${err.trimEnd('.', ' ')}. Trying again in ${wait / 1000} s.") }
            scheduleRetry(wait)
            return
        }
        backoff.reset()
        settleJob?.cancel()
        settleJob = job?.let { j -> CoroutineScope(j).launch { delay(SETTLE_MS); startingMarker.delete() } }
        fastSince = System.currentTimeMillis()
        DiagLog.log("tailnet: started as $host (" + (spec.s.controlUrl.trim().ifEmpty { "Tailscale" }) + ")")
        // The pref lives in the node's state: a node that ran with an exit node before keeps it unless told otherwise.
        Tailnet.setExitNode(desiredExit)?.let { DiagLog.log("tailnet: exit node ${desiredExit.ifEmpty { "none" }}: $it") }
        runCatching { applyPushWindowLocked() }.onFailure { DiagLog.log("tailnet: push window", it) }
        _ui.update { it.copy(running = Tailnet.running, error = null) }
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
            // No start in between: it would write into the state that is deleted below.
            retryJob?.cancel()
            retryJob = null
            spec = null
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
            namesFile.delete()
            lastNames = TailnetNames()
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
            // One bad share mustn't end this job (nothing would start the node again until the service restarts).
            if (st != null && st.inbox > 0) Tailnet.takeShares().forEach { sh ->
                runCatching { received(sh) }.onFailure { DiagLog.log("tailnet: couldn't show a chain from ${sh.from} (${it.javaClass.simpleName})") }
            }
            if (st != null && st.pushes > 0) runCatching { push.takeTailnet() }.onFailure { DiagLog.log("tailnet: couldn't take a push (${it.javaClass.simpleName})") }
            if (st != null && st.running) {
                markJoined(st.dnsName.substringBefore('.').ifEmpty { st.ips.firstOrNull() ?: "this phone" })
                if (wanted?.let { it.enabled && it.acceptRoutes } == true) setRoutes(st.routes)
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
            if (st != null && dials.check(st, now)) lock.withLock {
                // Not when the settings turned it off or restarted it meanwhile.
                val s = spec
                if (s != null && s.s.enabled && Tailnet.running) restartLocked(s)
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
                if (switched()) onSwitch()
                Tailnet.reportInterfaces(TUN_ADDRESSES)
                Tailnet.setDefaultInterface(underlyingInterface())
                Tailnet.networkChanged()
                fastSince = System.currentTimeMillis()
            }
            override fun onAvailable(network: Network) = changed()
            override fun onLost(network: Network) = changed()
            override fun onLinkPropertiesChanged(network: Network, lp: LinkProperties) = changed()
            // Wi-Fi becomes the default network only once it is validated, after onAvailable. Comes often (signal
            // strength): only a switch counts.
            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                if (cm.activeNetwork.let { it != null && it != lastNet }) changed()
            }

            /** The default network is another one than last time (losing it isn't a switch yet). */
            private fun switched(): Boolean {
                val n = cm.activeNetwork ?: return false
                if (n == lastNet) return false
                lastNet = n
                return true
            }
        }
        lastNet = cm.activeNetwork
        runCatching { cm.registerNetworkCallback(request, cb) }
            .onSuccess { netCallback = cb }
            .onFailure { DiagLog.log("tailnet: network callback", it) }
    }

    /** Dials failing right after a switch restart the node sooner; a start that failed is worth trying now. */
    private fun onSwitch() {
        dials.switched(System.currentTimeMillis())
        val j = job ?: return
        CoroutineScope(j).launch {
            lock.withLock {
                if (retryJob == null || Tailnet.running) return@withLock
                backoff.reset()
                scheduleRetry(1_000)
            }
        }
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

/** Waits between starts of a node that doesn't start: 5 s, doubling to 2 min (as iOS). */
internal class StartBackoff {
    private var ms = FIRST_MS

    fun next(): Long = ms.also { ms = minOf(ms * 2, MAX_MS) }
    fun reset() { ms = FIRST_MS }

    private companion object {
        const val FIRST_MS = 5_000L
        const val MAX_MS = 120_000L
    }
}

/** The tailnet's MagicDNS suffix and its devices' short names. */
internal data class TailnetNames(val suffix: String = "", val names: Set<String> = emptySet()) {
    /** After status [st]. A node without any device yet (just started, not logged in) doesn't make us forget them. */
    fun next(st: TailnetStatus): TailnetNames {
        val sfx = st.magicDnsSuffix.ifEmpty { st.dnsName.substringAfter('.', "") }.trimEnd('.').lowercase()
        if (st.peers.isEmpty()) return if (sfx.isEmpty() || sfx == suffix) this else TailnetNames(sfx)
        // Bare names are this tailnet's own devices only: a shared-in `nas` must not take the name from the LAN's.
        val own = st.peers.filter { !it.mullvad && it.dnsName.isNotEmpty() }
            .filter { it.dnsName.trimEnd('.').substringAfter('.', "").equals(sfx, ignoreCase = true) }
        return TailnetNames(sfx, own.map { it.shortName.lowercase() }.filter { it.isNotEmpty() }.toSet())
    }

    fun down() = Tailnet.Down(suffix, names)

    /** The file: the suffix, then one name per line. */
    fun text() = (listOf(suffix) + names.sorted()).joinToString("\n")

    companion object {
        fun parse(text: String): TailnetNames {
            val l = text.lines().map { it.trim() }
            return TailnetNames(l.firstOrNull().orEmpty(), l.drop(1).filter { it.isNotEmpty() }.toSet())
        }
    }
}

/**
 * Dials to devices that keep failing while the node says it's running: its paths went stale (seen on iOS after several
 * Wi-Fi ↔ cellular switches: nothing loaded until the tailnet was turned off and on). [check] logs them and says when to
 * restart the node, once per run of failures. Port of iOS `TailnetNode.watchDials`, same thresholds.
 */
internal class DialWatch(private val log: (String) -> Unit = { DiagLog.log(it) }) {
    private var logged = 0L
    /** The node was restarted for the current run of failures: not again until a dial works. */
    private var restarted = false
    private var restartedAt = 0L
    @Volatile private var switchedAt = 0L

    fun switched(now: Long) { switchedAt = now }

    /** With every status poll; [now] = unix ms. True: restart the node. */
    fun check(st: TailnetStatus, now: Long): Boolean {
        if (st.dialFails == 0L) {
            // A restarted node starts with no failures too: only a dial that got through ends the run (a device that is
            // simply offline must not restart the node over and over).
            if (logged > 0 && st.outboundConns > 0) { log("tailnet: dials work again"); logged = 0 }
            if (!restarted) logged = 0
            if (st.outboundConns > 0) restarted = false
            return false
        }
        if (logged == 0L || st.dialFails >= logged * 2) {
            logged = st.dialFails
            log("tailnet: ${st.dialFails} dial(s) failed: ${st.dialError}")
        }
        val failingMs = now - st.dialFailingAt
        // Failures to one address are most likely that device being offline: a restart would only drop the other
        // connections. Within 3 min of a network switch they are most likely the switch (even to a single device, e.g. a
        // camera behind a subnet router): sooner then, and regardless of the 10-minute limit.
        val afterSwitch = switchedAt > 0 && now - switchedAt < 180_000 && st.dialFailingAt >= switchedAt
        val due = if (afterSwitch) st.dialFails >= 3 && failingMs >= 15_000
            else st.dialFails >= 3 && st.dialFailTargets >= 2 && failingMs >= 45_000 && now - restartedAt > 600_000
        if (!st.running || restarted || !due) return false
        if (afterSwitch) switchedAt = 0
        restarted = true
        restartedAt = now
        log("tailnet: dials keep failing for ${failingMs / 1000} s (${st.dialError}); restarting the node")
        return true
    }
}
