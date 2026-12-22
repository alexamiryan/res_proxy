package dev.resproxy.ui

import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import dev.resproxy.container
import dev.resproxy.data.PushMerge
import dev.resproxy.data.PushPart
import dev.resproxy.data.PushPayload
import dev.resproxy.net.Tailnet
import dev.resproxy.push.IncomingPush
import dev.resproxy.data.PushQr
import dev.resproxy.push.BleTarget
import dev.resproxy.push.LanTarget
import dev.resproxy.push.PushBle
import dev.resproxy.push.PushBleScanner
import dev.resproxy.push.PushClient
import dev.resproxy.push.PushLink
import dev.resproxy.push.SocketLink
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.IOException
import java.text.DateFormat
import java.util.Date

/**
 * A resproxy://push link the app was opened with (the camera app scanned a pairing QR code): the Push page sends to it.
 * It could come from any web page or chat too (A1), so the page starts with nothing ticked, asks before sending and
 * forgets the link after one send or when the page is left.
 */
object IncomingPushLink {
    val qr = MutableStateFlow<PushQr?>(null)
}

/** Settings → Backup & transfer and the first-run card: take pushes from other devices for 10 minutes. */
@Composable
fun AcceptConfigsRow() {
    val ctx = LocalContext.current
    val c = ctx.container
    val until by c.push.until.collectAsState()
    val notice by c.push.notice.collectAsState()
    val qr by c.push.qr.collectAsState()
    val btNote by c.push.bluetoothNote.collectAsState()
    var showQr by remember { mutableStateOf(false) }
    val on = until > 0
    val askBluetooth = rememberLauncherForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { c.push.retryBluetooth() }
    SwitchRow(
        "Accept configs",
        if (!on && notice != null) notice
        else if (on) "On until ${DateFormat.getTimeInstance(DateFormat.SHORT).format(Date(until))} as “${c.push.deviceName()}”. " +
            "Push from the other device now, or scan this device's QR code there; you'll see what it sends before anything changes."
        else "Lets another ResProxy on this Wi-Fi, nearby over Bluetooth or on your tailnet push its setup here. Turns itself off after 10 minutes.",
        on,
    ) { v ->
        if (v) {
            c.push.open()
            val missing = if (PushBle.supported(ctx)) PushBle.missing(ctx, PushBle.receivePermissions) else emptyList()
            if (missing.isNotEmpty()) askBluetooth.launch(missing.toTypedArray())
        } else c.push.close()
    }
    if (on) {
        SettingRow("Show QR code", "Scan it on the other device to push without looking it up or typing a code", onClick = {
            c.push.updateQr()
            showQr = true
        })
        btNote?.let { n ->
            val missing = PushBle.supported(ctx) && PushBle.missing(ctx, PushBle.receivePermissions).isNotEmpty()
            if (missing) SettingRow(n, "Tap to allow, so devices nearby can push over Bluetooth", onClick = {
                askBluetooth.launch(PushBle.receivePermissions)
            }) else Hint(n + if (n == "Bluetooth is off") ": turn it on to accept pushes over Bluetooth too." else "")
        }
    }
    if (showQr) qr?.let { q -> PushQrDialog(q) { showQr = false } }
}

@Composable
private fun PushQrDialog(q: PushQr, onDismiss: () -> Unit) {
    val link = q.link()
    val bmp = remember(link) { runCatching { qrBitmap(link, 720) }.getOrNull() }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Push here from another device") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                bmp?.let { Image(it.asImageBitmap(), "QR code", Modifier.fillMaxWidth().aspectRatio(1f)) }
                Text("Android: scan it with the camera app. iPhone: ResProxy → Settings → Backup & transfer → Push to other devices → " +
                    "Scan QR code. No code to type: scanning it is enough.", style = MaterialTheme.typography.bodySmall)
                Text(
                    listOfNotNull(
                        q.addrs.takeIf { it.isNotEmpty() }?.joinToString(", ", prefix = "Wi-Fi: "),
                        "Bluetooth".takeIf { q.ble },
                    ).joinToString(" · ").ifEmpty { "No Wi-Fi address or Bluetooth here: connect to Wi-Fi or turn Bluetooth on." },
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        },
        confirmButton = { TextButton(onClick = onDismiss) { Text("Done") } },
    )
}

/** One device to push to: found on the tailnet (no code needed), on the LAN or over Bluetooth (code needed). */
private data class Target(
    val key: String, val name: String, val via: String, val platform: String,
    val tailnetAddr: String? = null, val lan: LanTarget? = null, val ble: BleTarget? = null,
)

private sealed interface SendState {
    data object Sending : SendState
    data object Sent : SendState
    data class Failed(val why: String) : SendState
}

/** Settings → Backup & transfer → Push to other devices. */
@Composable
fun PushPage() {
    val ctx = LocalContext.current
    val c = ctx.container
    val scope = rememberSafeScope()
    var full by remember { mutableStateOf(true) }
    val parts = remember { mutableStateMapOf<PushPart, Boolean>() }
    val chosen = PushPart.entries.filter { parts[it] == true }.toSet()
    val states = remember { mutableStateMapOf<String, SendState>() }
    var codeFor by remember { mutableStateOf<Pair<Target, PushClient>?>(null) }
    val pairing by IncomingPushLink.qr.collectAsState()
    /** The link last sent to (kept to show the result after the pending link is forgotten). */
    var sentQr by remember { mutableStateOf<PushQr?>(null) }
    var confirmQr by remember { mutableStateOf<PushQr?>(null) }
    LaunchedEffect(pairing) {
        if (pairing != null) { full = false; parts.clear(); sentQr = null; states.remove("qr") }
    }
    DisposableEffect(Unit) { onDispose { IncomingPushLink.qr.value = null } }

    // What this device has for each part (one line each).
    val preview by produceState<Map<PushPart, String>>(emptyMap()) {
        value = orNull("push preview") { PushMerge.summary(c.buildPush(PushPart.entries.toSet(), full = true)).toMap() }.orEmpty()
    }
    val lan by remember { c.push.nsd.discover() }.collectAsState(initial = emptyList())
    val tailnetUi by c.tailnet.ui.collectAsState()
    val tailnetTargets by produceState(emptyList<dev.resproxy.net.TailnetPushTarget>(), tailnetUi.running) {
        while (tailnetUi.running) {
            value = withContext(Dispatchers.IO) { Tailnet.pushTargets() }
            delay(8_000)
        }
        value = emptyList()
    }

    // Bluetooth: scanning pauses while a send is under way (it competes for the radio).
    val scanner = remember { PushBleScanner(ctx.applicationContext) }
    var bleGrant by remember { mutableStateOf(0) }
    val askBluetooth = rememberLauncherForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { bleGrant++ }
    val bleSupported = remember { PushBle.supported(ctx) }
    val bleMissing = remember(bleGrant) { if (bleSupported) PushBle.missing(ctx, PushBle.sendPermissions) else emptyList() }
    val bleOn by produceState(PushBle.enabled(ctx)) { while (true) { value = PushBle.enabled(ctx); delay(3_000) } }
    LaunchedEffect(Unit) { if (bleSupported && bleMissing.isNotEmpty()) askBluetooth.launch(bleMissing.toTypedArray()) }
    val busy = codeFor != null || states.values.any { it == SendState.Sending }
    var ble by remember { mutableStateOf(emptyList<BleTarget>()) }
    LaunchedEffect(bleGrant, bleOn, busy) {
        if (!busy && bleSupported && bleMissing.isEmpty() && bleOn) scanner.discover().collect { ble = it }
    }

    val targets = run {
        val tn = tailnetTargets.map { Target("t:" + it.addr, it.name.ifEmpty { it.device }, "Tailnet", it.platform, tailnetAddr = it.addr) }
        val names = tn.map { it.name }.toMutableSet()
        val l = lan.filter { it.name !in names }.map { Target("l:" + it.name, it.name, "Wi-Fi", it.platform, lan = it) }
        names += l.map { it.name }
        tn + l + ble.filter { it.name !in names }.map { Target("b:" + it.device.address, it.name, "Bluetooth", it.platform, ble = it) }
    }

    suspend fun payload(): String? {
        val p = c.buildPush(chosen, full).encode()
        return if (p.toByteArray().size > PushPayload.MAX_BYTES) null else p
    }

    fun send(t: Target) {
        if (!full && chosen.isEmpty()) return
        states[t.key] = SendState.Sending
        scope.launch {
            val data = try {
                payload() ?: throw IOException("Too large to push")
            } catch (e: IOException) { // or accounts that can't be read
                states[t.key] = SendState.Failed(e.message ?: "Couldn't read this device's setup")
                return@launch
            }
            if (t.tailnetAddr != null) {
                val err = withContext(Dispatchers.IO) { Tailnet.sendPush(t.tailnetAddr, data) }
                states[t.key] = if (err == null) SendState.Sent else SendState.Failed(err)
                return@launch
            }
            runCatching {
                val link: PushLink = when {
                    t.lan != null -> SocketLink.connect(t.lan.addrs)
                    t.ble != null -> scanner.connect(t.ble, c.appScope)
                    else -> error("Nothing to connect to")
                }
                PushClient.open(link, c.push.deviceName())
            }
                .onSuccess { states.remove(t.key); codeFor = t to it }
                .onFailure { states[t.key] = SendState.Failed(it.message ?: "Couldn't reach ${t.name}") }
        }
    }

    /** Pairing QR code: the addresses it carries, then Bluetooth. Null when it arrived, else why not. */
    suspend fun sendQr(q: PushQr): String? {
        val data = try { payload() } catch (e: IOException) { return e.message } ?: return "Too large to push"
        val addrs = SocketLink.parse(q.addrs)
        var why = if (addrs.isEmpty()) "it has no Wi-Fi address" else null
        val link: PushLink = (if (addrs.isNotEmpty()) runCatching { SocketLink.connect(addrs) }.onFailure { why = it.message }.getOrNull() else null)
            ?: run {
                if (!q.ble) return "Can't reach ${q.name} on this network ($why). Connect both to the same Wi-Fi, or turn Bluetooth on there and show a new QR code."
                if (!bleSupported) return "Can't reach ${q.name} on this network, and Bluetooth needs Android 10 here."
                if (bleMissing.isNotEmpty()) return "Can't reach ${q.name} on this network. Allow Nearby devices for ResProxy to send over Bluetooth."
                if (!PushBle.enabled(ctx)) return "Can't reach ${q.name} on this network. Turn Bluetooth on to send over Bluetooth."
                val t = scanner.find(q.bleId) ?: return "${q.name} isn't on this network or nearby over Bluetooth. Is Accept configs still on there?"
                runCatching { scanner.connect(t, c.appScope) }.getOrElse { return it.message }
            }
        return PushClient.sendQr(link, q, data)
    }

    SettingsGroup("What to push") {
        Row(Modifier.padding(horizontal = 16.dp, vertical = 8.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            FilterChip(full, { full = true }, label = { Text("Everything") })
            FilterChip(!full, { full = false }, label = { Text("Choose") })
        }
        if (full) Hint("Replaces the whole setup on the other device and disconnects it there. Its Mullvad device and tailnet name stay its own.")
        else PushPart.entries.forEach { p ->
            Row(
                Modifier.fillMaxWidth().clickable { parts[p] = parts[p] != true }.padding(horizontal = 8.dp, vertical = 2.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Checkbox(parts[p] == true, { parts[p] = it })
                Column(Modifier.weight(1f)) {
                    Text(p.label, style = MaterialTheme.typography.bodyLarge)
                    Text(preview[p] ?: p.hint, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        }
    }

    (pairing ?: sentQr)?.let { q ->
        SettingsGroup("From the QR code") {
            val st = states["qr"]
            val pending = pairing != null
            SettingRow(
                q.name.ifEmpty { "Scanned device" },
                listOfNotNull(
                    q.platform.replaceFirstChar { it.uppercase() }.ifEmpty { null },
                    when (st) {
                        SendState.Sending -> "sending…"
                        SendState.Sent -> "sent: tap Apply there"
                        is SendState.Failed -> st.why
                        null -> qrDestination(q)
                    },
                ).joinToString(" · "),
                onClick = if (!pending || st == SendState.Sending || (!full && chosen.isEmpty())) null else ({ confirmQr = q }),
                trailing = { if (pending) Text("Push", color = MaterialTheme.colorScheme.primary) },
            )
            Hint(if (pending) "Choose what to send above. Push only to a QR code you scanned on your own device's screen: a link from a web page or a chat could send your logins to someone else."
                else "Scan the QR code again to push once more. A QR code works only while Accept configs stays on there.")
        }
    }

    confirmQr?.let { q ->
        AlertDialog(
            onDismissRequest = { confirmQr = null },
            title = { Text("Send to ${q.name.ifEmpty { "this device" }}?") },
            text = {
                Text("Send ${if (full) "everything (all logins, keys and settings)" else chosen.joinToString(", ") { it.label }} to " +
                    "“${q.name.ifEmpty { "unnamed device" }}” at ${qrDestination(q)}? Only if you scanned this code on your own device's screen.")
            },
            confirmButton = {
                TextButton(onClick = {
                    confirmQr = null
                    states["qr"] = SendState.Sending
                    // One send per link, whatever the result.
                    sentQr = q
                    IncomingPushLink.qr.value = null
                    scope.launch {
                        val e = sendQr(q)
                        states["qr"] = if (e == null) SendState.Sent else SendState.Failed(e)
                    }
                }) { Text("Send") }
            },
            dismissButton = { TextButton(onClick = { confirmQr = null }) { Text("Cancel") } },
        )
    }

    SettingsGroup("Devices") {
        Hint("On the other device: Settings → Backup & transfer → Accept configs. It shows up here within a few seconds " +
            "(same Wi-Fi, nearby over Bluetooth, or your tailnet while ResProxy runs here with the tailnet on). " +
            "Not showing up? Tap Show QR code there and scan it with the camera app.")
        if (bleSupported && bleMissing.isNotEmpty()) {
            SettingRow("Also look over Bluetooth", "Allow Nearby devices for ResProxy", onClick = { askBluetooth.launch(bleMissing.toTypedArray()) })
            GroupDivider()
        } else if (bleSupported && !bleOn) {
            Hint("Bluetooth is off: turn it on to find devices nearby too.")
        }
        if (targets.isEmpty()) Row(Modifier.padding(16.dp), verticalAlignment = Alignment.CenterVertically) {
            CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp)
            Spacer(Modifier.width(12.dp))
            Text("Looking for devices accepting configs…", style = MaterialTheme.typography.bodyMedium)
        }
        targets.forEachIndexed { i, t ->
            if (i > 0) GroupDivider()
            val st = states[t.key]
            SettingRow(
                t.name,
                listOf(t.via, t.platform.replaceFirstChar { it.uppercase() }).filter { it.isNotEmpty() }.joinToString(" · ") +
                    when (st) {
                        SendState.Sending -> " · connecting…"
                        SendState.Sent -> " · sent: tap Apply there"
                        is SendState.Failed -> " · " + st.why
                        null -> ""
                    },
                onClick = if (st == SendState.Sending || (!full && chosen.isEmpty())) null else ({ send(t) }),
                trailing = { Text(if (st == SendState.Sent) "Again" else "Push", color = MaterialTheme.colorScheme.primary) },
            )
        }
        if (!full && chosen.isEmpty()) Hint("Choose at least one part.")
    }

    codeFor?.let { (t, client) ->
        var code by remember(client) { mutableStateOf("") }
        var sending by remember(client) { mutableStateOf(false) }
        AlertDialog(
            onDismissRequest = {},
            title = { Text("Code from ${t.name}") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("${t.name} shows a 6-digit code. Type it here: that proves you're pushing to that device and not to someone else nearby.")
                    OutlinedTextField(code, { v -> code = v.filter(Char::isDigit).take(6) }, singleLine = true, label = { Text("Code") },
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword), modifier = Modifier.fillMaxWidth())
                    if (sending) {
                        // The receiver's user types this there before the config is accepted (A8).
                        Text("On ${t.name}, type this confirm code:")
                        Text(client.confirmCode.chunked(3).joinToString(" "), style = MaterialTheme.typography.displaySmall, fontWeight = FontWeight.Bold)
                        CircularProgressIndicator()
                    }
                }
            },
            confirmButton = {
                TextButton(enabled = code.length == 6 && !sending, onClick = {
                    sending = true
                    scope.launch {
                        val data = payload()
                        val e = if (data == null) "Too large to push" else client.send(code, data)
                        client.close()
                        states[t.key] = if (e == null) SendState.Sent else SendState.Failed(e)
                        codeFor = null
                    }
                }) { Text("Push") }
            },
            dismissButton = {
                TextButton(onClick = { client.cancel(); states.remove(t.key); codeFor = null }) { Text("Cancel") }
            },
        )
    }
}

/** Where a pairing link sends: its Wi-Fi addresses (private ones only) and / or Bluetooth. */
private fun qrDestination(q: PushQr): String =
    listOfNotNull(q.addrs.takeIf { it.isNotEmpty() }?.joinToString(", "), "Bluetooth".takeIf { q.ble }).joinToString(" or ").ifEmpty { "no address" }

/** App-wide: a LAN sender's code to show, and pushes waiting for Apply / Discard. */
@Composable
fun PushDialogs() {
    val ctx = LocalContext.current
    val c = ctx.container
    val lanCode by c.push.lanCode.collectAsState()
    val incoming by c.push.incoming.collectAsState()

    lanCode?.takeIf { it.confirm }?.let { l ->
        var typed by remember(l) { mutableStateOf("") }
        AlertDialog(
            onDismissRequest = {},
            title = { Text("Confirm the push from ${l.from}") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    Text("The sending device now shows a confirm code. Type it here; nothing is shown or applied until it matches.")
                    OutlinedTextField(typed, { v -> typed = v.filter(Char::isDigit).take(6) }, singleLine = true, label = { Text("Confirm code") },
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword), modifier = Modifier.fillMaxWidth())
                    if (l.wrong) Text("That isn't it. ${l.triesLeft} ${if (l.triesLeft == 1) "try" else "tries"} left.",
                        color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
                    Text(if (l.via == "Bluetooth") "Over Bluetooth." else "From ${l.address} on this network.", style = MaterialTheme.typography.bodySmall)
                }
            },
            confirmButton = { TextButton(enabled = typed.length == 6, onClick = { c.push.confirmLan(typed) }) { Text("Confirm") } },
            dismissButton = { TextButton(onClick = { c.push.rejectLan() }) { Text("Refuse") } },
        )
    }

    lanCode?.takeIf { !it.confirm }?.let { l ->
        AlertDialog(
            onDismissRequest = {},
            title = { Text("${l.from} wants to push settings") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    Text("Type this code on ${l.from}:")
                    Text(l.code.chunked(3).joinToString(" "), style = MaterialTheme.typography.displaySmall, fontWeight = FontWeight.Bold)
                    Text(if (l.via == "Bluetooth") "Over Bluetooth. You'll see what it sends before anything changes."
                        else "From ${l.address} on this network. You'll see what it sends before anything changes.", style = MaterialTheme.typography.bodySmall)
                }
            },
            confirmButton = {},
            dismissButton = { TextButton(onClick = { c.push.rejectLan() }) { Text("Refuse") } },
        )
    }

    incoming.firstOrNull()?.let { p -> PushPreview(p) }
}

@Composable
private fun PushPreview(p: IncomingPush) {
    val ctx = LocalContext.current
    val c = ctx.container
    var busy by remember(p.id) { mutableStateOf(false) }
    val warnings by produceState(emptyList<String>(), p.id) {
        value = orNull("push warnings") { PushMerge.warnings(p.payload, c.vpn.profiles(), c.vpn.mullvad() != null, c.settings.current()) }
            ?: listOf("This device's saved VPN profiles can't be read, so what this push replaces isn't known.")
    }
    val summary = remember(p.id) { PushMerge.summary(p.payload) }
    AlertDialog(
        onDismissRequest = {},
        title = { Text(if (p.own == null) "Settings from “${p.from}” (name not verified)" else "Settings from ${p.from}") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text("Over ${when (p.via) { "LAN" -> "the local network" + (if (p.peer.isNotEmpty()) " from ${p.peer}" else ""); "Bluetooth" -> "Bluetooth"; else -> "the tailnet" }}, " +
                    DateFormat.getTimeInstance(DateFormat.SHORT).format(Date(p.payload.createdAt.takeIf { it > 0 } ?: System.currentTimeMillis())),
                    style = MaterialTheme.typography.bodySmall)
                if (p.own == false) Text("Not one of your own tailnet devices. Apply only if you know where this came from.",
                    color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
                summary.forEach { (part, line) ->
                    Text("• ${part.label}: $line", style = MaterialTheme.typography.bodyMedium)
                }
                warnings.forEach { Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall) }
                Text(
                    if (p.payload.full) "This replaces everything on this device and disconnects. Its tailnet name stays."
                    else "Only these parts change; the rest stays as it is.",
                    style = MaterialTheme.typography.bodySmall,
                )
                if (busy) CircularProgressIndicator()
            }
        },
        confirmButton = {
            TextButton(enabled = !busy, onClick = {
                busy = true
                // In appScope: applying swaps the first-run UI out, which would cancel a composition-scoped job.
                c.appScope.launch {
                    val r = runCatching { c.applyPush(p.payload) }
                    withContext(Dispatchers.Main) {
                        c.push.dismiss(p.id)
                        Toast.makeText(ctx, r.fold({ if (p.payload.full) "Applied — tap Connect to start" else "Applied" }, { "Couldn't apply: ${it.message}" }), Toast.LENGTH_LONG).show()
                    }
                }
            }) { Text("Apply") }
        },
        dismissButton = { TextButton(enabled = !busy, onClick = { c.push.dismiss(p.id) }) { Text("Discard") } },
    )
}
