package dev.resproxy.push

import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Build
import androidx.core.app.NotificationCompat
import dev.resproxy.App
import dev.resproxy.MainActivity
import dev.resproxy.R
import dev.resproxy.data.DiagLog
import dev.resproxy.data.PushPayload
import dev.resproxy.net.Tailnet
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import java.io.File

/** A push waiting for the user's Apply or Discard. */
data class IncomingPush(
    val id: Long,
    val from: String,
    /** "LAN" or "Tailnet". */
    val via: String,
    /** Tailnet: the sender is this user's own untagged device; null on the LAN (no identity there). */
    val own: Boolean?,
    val payload: PushPayload,
)

/**
 * Receiving config pushes (shared/FORMAT.md → Config push): the accept window (10 minutes at most, its end kept in
 * `files/accept_until`, not in settings or backups), the LAN listener and Bonjour advertisement while it is open, and
 * the pushes waiting for the user. The tailnet side runs in the node ([dev.resproxy.vpn.TailnetController] opens its
 * listener from [until]); its pushes come in through [received].
 */
class PushHub(private val context: Context, private val scope: CoroutineScope, private val joinedName: () -> String?) {
    private val file = File(context.filesDir, "accept_until")
    private val _until = MutableStateFlow(runCatching { file.readText().trim().toLong() }.getOrDefault(0L).takeIf { it > System.currentTimeMillis() } ?: 0L)
    /** When the accept window ends (unix ms), 0 = closed. */
    val until: StateFlow<Long> = _until.asStateFlow()

    private val _incoming = MutableStateFlow<List<IncomingPush>>(emptyList())
    val incoming: StateFlow<List<IncomingPush>> = _incoming.asStateFlow()

    private val _lanCode = MutableStateFlow<LanIncoming?>(null)
    /** A LAN sender is waiting for the code shown here. */
    val lanCode: StateFlow<LanIncoming?> = _lanCode.asStateFlow()

    val nsd = PushNsd(context)
    private val _notice = MutableStateFlow<String?>(null)
    /** Why the window closed early (shown under the switch). */
    val notice: StateFlow<String?> = _notice.asStateFlow()

    private val server = PushLanServer(scope, ::deviceName, { _lanCode.value = it }, { from, p -> received(from, "LAN", null, p) }) {
        scope.launch {
            close()
            _notice.value = "Turned off: several devices on this network started a push and stopped before sending. " +
                "Turn it on again when you push."
        }
    }
    private var timer: Job? = null
    private var seq = 0L

    init {
        if (_until.value > 0) startWindow()
    }

    /** Name other devices see: this phone's tailnet name once joined, else the model (and the Android user). */
    fun deviceName(): String {
        joinedName()?.let { return it }
        val user = android.os.Process.myUserHandle().hashCode()
        val model = Build.MODEL ?: "Android"
        return if (user != 0) "$model · user $user" else model
    }

    fun open(minutes: Int = WINDOW_MIN) {
        val end = System.currentTimeMillis() + minutes * 60_000L
        runCatching { file.writeText(end.toString()) }
        _until.value = end
        _notice.value = null
        DiagLog.log("push: accepting configs for $minutes min")
        startWindow()
    }

    fun close() {
        if (_until.value == 0L) return
        file.delete()
        _until.value = 0
        timer?.cancel()
        server.stop()
        nsd.unregister()
        _lanCode.value = null
        DiagLog.log("push: no longer accepting configs")
    }

    private fun startWindow() {
        val port = runCatching { server.start() }.getOrElse { DiagLog.log("push: LAN listener", it); 0 }
        if (port > 0) nsd.register(deviceName(), port)
        timer?.cancel()
        timer = scope.launch {
            delay((_until.value - System.currentTimeMillis()).coerceAtLeast(0))
            close()
        }
    }

    /** The user dismissed a LAN code: the sender is told. */
    fun rejectLan() {
        server.cancelSession()
        _lanCode.value = null
    }

    fun takeTailnet() {
        Tailnet.takePushes().forEach { p ->
            val payload = runCatching { PushPayload.decode(p.data) }.getOrNull()
            if (payload == null) DiagLog.log("push: unreadable config from ${p.from}")
            else received(p.from, "Tailnet", p.own, payload)
        }
    }

    fun received(from: String, via: String, own: Boolean?, payload: PushPayload) {
        val item = IncomingPush(++seq, from, via, own, payload)
        _incoming.update { (it + item).takeLast(3) }
        DiagLog.log("push: $from sent ${if (payload.full) "everything" else payload.parts.joinToString(", ")} over the ${via.lowercase()}")
        notify(item)
    }

    fun dismiss(id: Long) {
        _incoming.update { l -> l.filterNot { it.id == id } }
        context.getSystemService(NotificationManager::class.java).cancel(NOTIFY_ID)
    }

    private fun notify(p: IncomingPush) {
        val nm = context.getSystemService(NotificationManager::class.java)
        if (!nm.areNotificationsEnabled()) return
        val open = Intent(context, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
        val n = NotificationCompat.Builder(context, App.CHANNEL_SHARES)
            .setSmallIcon(R.drawable.ic_shield)
            .setContentTitle("${p.from} pushed settings")
            .setContentText("Open ResProxy to look at them and apply")
            .setAutoCancel(true)
            .setContentIntent(PendingIntent.getActivity(context, NOTIFY_ID, open, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT))
            .build()
        runCatching { nm.notify(NOTIFY_ID, n) }
    }

    companion object {
        const val WINDOW_MIN = 10
        private const val NOTIFY_ID = 4242
    }
}
