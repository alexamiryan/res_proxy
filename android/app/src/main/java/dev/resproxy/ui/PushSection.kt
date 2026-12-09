package dev.resproxy.ui

import android.widget.Toast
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
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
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
import dev.resproxy.push.LanTarget
import dev.resproxy.push.PushLanClient
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.text.DateFormat
import java.util.Date

/** Settings → Backup & transfer and the first-run card: take pushes from other devices for 10 minutes. */
@Composable
fun AcceptConfigsRow() {
    val c = LocalContext.current.container
    val until by c.push.until.collectAsState()
    val notice by c.push.notice.collectAsState()
    val on = until > 0
    SwitchRow(
        "Accept configs",
        if (!on && notice != null) notice
        else if (on) "On until ${DateFormat.getTimeInstance(DateFormat.SHORT).format(Date(until))} as “${c.push.deviceName()}”. " +
            "Push from the other device now; you'll see what it sends before anything changes."
        else "Lets another ResProxy on this Wi-Fi or your tailnet push its setup here. Turns itself off after 10 minutes.",
        on,
    ) { v -> if (v) c.push.open() else c.push.close() }
}

/** One device to push to: found on the tailnet (no code needed) or on the LAN (code needed). */
private data class Target(val key: String, val name: String, val via: String, val platform: String, val tailnetAddr: String? = null, val lan: LanTarget? = null)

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
    val scope = rememberCoroutineScope()
    var full by remember { mutableStateOf(true) }
    val parts = remember { mutableStateMapOf<PushPart, Boolean>() }
    val chosen = PushPart.entries.filter { parts[it] == true }.toSet()
    val states = remember { mutableStateMapOf<String, SendState>() }
    var codeFor by remember { mutableStateOf<Pair<Target, PushLanClient>?>(null) }

    // What this device has for each part (one line each).
    val preview by produceState<Map<PushPart, String>>(emptyMap()) {
        value = PushMerge.summary(c.buildPush(PushPart.entries.toSet(), full = true)).toMap()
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
    val targets = run {
        val tn = tailnetTargets.map { Target("t:" + it.addr, it.name.ifEmpty { it.device }, "Tailnet", it.platform, tailnetAddr = it.addr) }
        val names = tn.map { it.name }.toSet()
        tn + lan.filter { it.name !in names }.map { Target("l:" + it.name, it.name, "LAN", it.platform, lan = it) }
    }

    suspend fun payload(): String? {
        val p = c.buildPush(chosen, full).encode()
        return if (p.toByteArray().size > PushPayload.MAX_BYTES) null else p
    }

    fun send(t: Target) {
        if (!full && chosen.isEmpty()) return
        states[t.key] = SendState.Sending
        scope.launch {
            val data = payload() ?: run { states[t.key] = SendState.Failed("Too large to push"); return@launch }
            if (t.tailnetAddr != null) {
                val err = withContext(Dispatchers.IO) { Tailnet.sendPush(t.tailnetAddr, data) }
                states[t.key] = if (err == null) SendState.Sent else SendState.Failed(err)
            } else {
                val l = t.lan ?: return@launch
                runCatching { PushLanClient.open(l.host, l.port, c.push.deviceName()) }
                    .onSuccess { codeFor = t to it }
                    .onFailure { states[t.key] = SendState.Failed(it.message ?: "Couldn't reach ${t.name}") }
            }
        }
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

    SettingsGroup("Devices") {
        Hint("On the other device: Settings → Backup & transfer → Accept configs. It shows up here within a few seconds " +
            "(same Wi-Fi, or your tailnet while ResProxy runs here with the tailnet on).")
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
                        SendState.Sending -> " · sending…"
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
        var busy by remember(client) { mutableStateOf(false) }
        var err by remember(client) { mutableStateOf<String?>(null) }
        AlertDialog(
            onDismissRequest = {},
            title = { Text("Code from ${t.name}") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("${t.name} shows a 6-digit code. Type it here: that proves you're pushing to that device and not to someone else on this network.")
                    OutlinedTextField(code, { v -> code = v.filter(Char::isDigit).take(6); err = null }, singleLine = true, label = { Text("Code") },
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword), modifier = Modifier.fillMaxWidth())
                    err?.let { Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall) }
                    if (busy) CircularProgressIndicator()
                }
            },
            confirmButton = {
                TextButton(enabled = code.length == 6 && !busy, onClick = {
                    busy = true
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

/** App-wide: a LAN sender's code to show, and pushes waiting for Apply / Discard. */
@Composable
fun PushDialogs() {
    val ctx = LocalContext.current
    val c = ctx.container
    val lanCode by c.push.lanCode.collectAsState()
    val incoming by c.push.incoming.collectAsState()

    lanCode?.let { l ->
        AlertDialog(
            onDismissRequest = {},
            title = { Text("${l.from} wants to push settings") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    Text("Type this code on ${l.from}:")
                    Text(l.code.chunked(3).joinToString(" "), style = MaterialTheme.typography.displaySmall, fontWeight = FontWeight.Bold)
                    Text("From ${l.address} on this network. You'll see what it sends before anything changes.", style = MaterialTheme.typography.bodySmall)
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
        value = PushMerge.warnings(p.payload, c.vpn.profiles(), c.vpn.mullvad() != null)
    }
    val summary = remember(p.id) { PushMerge.summary(p.payload) }
    AlertDialog(
        onDismissRequest = {},
        title = { Text("Settings from ${p.from}") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text("Over the ${if (p.via == "LAN") "local network" else "tailnet"}, " +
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
