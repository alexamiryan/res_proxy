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
import dev.resproxy.data.PushQr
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
    /** "LAN", "Bluetooth" or "Tailnet". */
    val via: String,
    /** Tailnet: the sender is this user's own untagged device; null on the LAN (no identity there). */
    val own: Boolean?,
    val payload: PushPayload,
    /** LAN: the sender's address; Bluetooth: "Bluetooth"; tailnet: "" ([from] is its tailnet name then). */
    val peer: String = "",
)

/**
 * Receiving config pushes (shared/FORMAT.md → Config push): the accept window (10 minutes at most, its end kept in
 * `files/accept_until`, not in settings or backups), the LAN listener with its Bonjour advertisement, the Bluetooth
 * advert and the pairing QR code while it is open, and the pushes waiting for the user. The tailnet side runs in the node ([dev.resproxy.vpn.TailnetController] opens its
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

    @Volatile private var qrWindow: QrWindow? = null
    private val _qr = MutableStateFlow<PushQr?>(null)
    /** The pairing QR code's contents while the window is open (shared/FORMAT.md → QR pairing). */
    val qr: StateFlow<PushQr?> = _qr.asStateFlow()

    private val receiver = PushReceiver(scope, ::deviceName, { qrWindow }, { _lanCode.value = it }, { from, via, peer, p -> received(from, via, null, p, peer) }, ::windowOpen) {
        scope.launch {
            close()
            _notice.value = "Turned off: several devices started a push and stopped before sending. " +
                "Turn it on again when you push."
        }
    }
    private val lan = PushLanListener(scope, receiver) { nsd.isLanAddress(it) }
    private val ble = PushBleReceiver(context, scope, receiver) { deviceName() to (qrWindow?.keys?.public?.let(dev.resproxy.data.PushKeys::bleId) ?: "") }
    /** Why Bluetooth isn't advertising while the window is open (null = it is, or not applicable). */
    val bluetoothNote: StateFlow<String?> = ble.state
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
        lan.stop()
        ble.stop()
        receiver.stop()
        nsd.unregister()
        qrWindow = null
        _qr.value = null
        _lanCode.value = null
        DiagLog.log("push: no longer accepting configs")
    }

    private fun startWindow() {
        if (qrWindow == null) { qrWindow = QrWindow(); receiver.reset() }
        val port = runCatching { lan.start() }.getOrElse { DiagLog.log("push: LAN listener", it); 0 }
        if (port > 0) nsd.register(deviceName(), port)
        ble.start()
        updateQr()
        timer?.cancel()
        timer = scope.launch {
            // In short steps: a delay stands still while the phone sleeps, and the window must not outlive it (F7).
            // The steps' sum bounds it too, should the clock be set back.
            var left = _until.value - System.currentTimeMillis()
            while (left > 0 && System.currentTimeMillis() < _until.value) {
                val step = minOf(left, 15_000L)
                delay(step)
                left -= step
            }
            close()
        }
    }

    /** Whether the window is open by the clock; closes one that has run out. */
    private fun windowOpen(): Boolean {
        if (System.currentTimeMillis() < _until.value) return true
        if (_until.value != 0L) scope.launch { if (System.currentTimeMillis() >= _until.value) close() } // not one reopened since
        return false
    }

    /** Rebuilds the QR code (addresses change with the network, Bluetooth with its switch). */
    fun updateQr() {
        val w = qrWindow ?: return
        val addrs = if (lan.port > 0) nsd.localAddresses().map { "$it:${lan.port}" } else emptyList()
        _qr.value = PushQr(deviceName(), "android", w.keys.public, w.secret, addrs, ble = ble.running)
    }

    /** Bluetooth permission granted or Bluetooth turned on while the window is open: try advertising again. */
    fun retryBluetooth() {
        if (!windowOpen()) return
        ble.start()
        updateQr()
    }

    /** The user typed the confirm code the sending device shows. */
    fun confirmLan(code: String) = receiver.confirm(code)

    /** The user dismissed a code: the sender is told. */
    fun rejectLan() {
        receiver.cancelSession()
        _lanCode.value = null
    }

    fun takeTailnet() {
        Tailnet.takePushes().forEach { p ->
            val payload = runCatching { PushPayload.decode(p.data) }.getOrNull()
            if (payload == null) DiagLog.log("push: unreadable config from ${p.from}")
            else received(p.from, "Tailnet", p.own, payload)
        }
    }

    fun received(from: String, via: String, own: Boolean?, payload: PushPayload, peer: String = "") {
        val item = IncomingPush(++seq, from, via, own, payload, peer)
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
