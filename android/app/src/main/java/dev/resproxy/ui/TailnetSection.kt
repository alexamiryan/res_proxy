package dev.resproxy.ui

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.net.VpnService
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ExpandLess
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import dev.resproxy.AppContainer
import dev.resproxy.container
import dev.resproxy.data.AppSettings
import dev.resproxy.data.SplitMode
import dev.resproxy.data.TailnetSettings
import dev.resproxy.data.TunnelMode
import dev.resproxy.data.chain
import dev.resproxy.net.TailnetPeer
import dev.resproxy.net.TailnetStatus
import dev.resproxy.vpn.Phase
import dev.resproxy.vpn.TailnetController
import dev.resproxy.vpn.TunnelController
import dev.resproxy.vpn.TunnelState
import java.text.DateFormat
import java.util.Date
import kotlinx.coroutines.launch

/** One-line state for the settings hub. */
fun tailnetSummary(s: TailnetSettings, st: TailnetStatus?): String = when {
    !s.enabled -> "Off"
    st == null -> "On · not running"
    st.running -> listOfNotNull(st.dnsName.substringBefore('.').ifEmpty { null }, st.ips.firstOrNull()).joinToString(" · ").ifEmpty { "Connected" }
    st.needsLogin -> "Waiting for sign-in"
    else -> "Connecting…"
}

/**
 * Home screen card: the tailnet's state, an on/off switch and, when needed, "Finish signing in". Tapping it opens
 * Settings → Tailnet; so does the switch until the phone has been added (the setup is there).
 */
@Composable
fun TailnetCard(s: TailnetSettings, onOpen: () -> Unit) {
    val ctx = LocalContext.current
    val c = ctx.container
    val scope = rememberCoroutineScope()
    val ui by c.tailnet.ui.collectAsState()
    val joinedAs by c.tailnet.joined.collectAsState()
    val start = rememberTailnetStart()
    val st = ui.status
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(horizontal = 16.dp, vertical = 4.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f).clickable(onClick = onOpen).padding(vertical = 10.dp)) {
                    Text("Tailnet", style = MaterialTheme.typography.labelMedium)
                    val running = s.enabled && st != null && st.running
                    val title = when {
                        joinedAs == null && !s.enabled -> "Not set up"
                        ui.error != null && s.enabled -> "Couldn't start"
                        running -> st!!.dnsName.substringBefore('.').ifEmpty { "Connected" }
                        s.enabled && st != null && st.needsLogin -> "Waiting for sign-in"
                        else -> tailnetSummary(s, st)
                    }
                    Text(title, style = MaterialTheme.typography.titleMedium)
                    val line = when {
                        joinedAs == null && !s.enabled -> "Tap to add this phone to your Tailscale network"
                        running && st!!.ips.isNotEmpty() -> st.ips.first()
                        else -> null
                    }
                    line?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant) }
                }
                Switch(s.enabled, { v ->
                    if (v && joinedAs == null) onOpen() else scope.launch { setTailnetEnabled(c, v, null) }
                })
            }
            if (s.enabled && st != null && st.needsLogin && st.authUrl.isNotEmpty()) {
                Button(onClick = { openLogin(ctx, st.authUrl) }, modifier = Modifier.padding(bottom = 8.dp)) { Text("Finish signing in") }
            }
        }
    }
}

/** Turns ResProxy on (the tailnet runs inside it), asking for the VPN permission first if needed. */
@Composable
private fun rememberTailnetStart(): () -> Unit {
    val ctx = LocalContext.current
    val consent = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        if (it.resultCode == Activity.RESULT_OK) TunnelController.connect(ctx)
    }
    return { VpnService.prepare(ctx)?.let { consent.launch(it) } ?: TunnelController.connect(ctx) }
}

/** The tailnet switch: on or off in the active chain (a running VPN starts / stops the node). [start]: also turn
 *  ResProxy on if it's off (adding this phone needs the node running). */
private suspend fun setTailnetEnabled(c: AppContainer, on: Boolean, start: (() -> Unit)?) {
    c.settings.update { it.copy(tailnet = it.tailnet.copy(enabled = on)) }
    if (on && start != null && !c.settings.current().wasConnected) start()
}

private fun openLogin(ctx: Context, url: String) {
    runCatching { ctx.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }
}

/** Settings → Tailnet: setup (auth key or browser sign-in) until this phone has joined, then its state and options. */
@Composable
fun TailnetSettingsPage(s: AppSettings, update: ((AppSettings) -> AppSettings) -> Unit) {
    val c = LocalContext.current.container
    val joinedAs by c.tailnet.joined.collectAsState()
    if (joinedAs == null && !s.tailnet.enabled) TailnetSetup(s, update) else TailnetJoined(s, joinedAs, update)
}

private enum class SignIn { KEY, BROWSER }

/** Not in a tailnet yet: pick how to add the phone, then "Add this phone". */
@Composable
private fun TailnetSetup(s: AppSettings, update: ((AppSettings) -> AppSettings) -> Unit) {
    val c = LocalContext.current.container
    val scope = rememberCoroutineScope()
    val start = rememberTailnetStart()
    var method by rememberSaveable { mutableStateOf(SignIn.KEY) }
    var key by rememberSaveable { mutableStateOf<String?>(null) }
    LaunchedEffect(Unit) { if (key == null) key = c.tailnetSecrets.get().authKey }
    val k = key.orEmpty().trim()
    val keyLooksRight = k.startsWith("tskey-") && k.length > 12
    val canAdd = method == SignIn.BROWSER || keyLooksRight

    Hint(
        "Add this phone to your Tailscale network. Apps on it then reach your other devices by name while ResProxy is " +
            "on, in the chains you turn the tailnet on for. Adding it turns ResProxy on. The Tailscale app isn't needed.",
        Modifier.padding(horizontal = 16.dp),
    )

    SettingsGroup("How to add this phone") {
        MethodRow(
            "With an auth key", "Recommended. Nothing to sign in to on this phone.",
            selected = method == SignIn.KEY,
        ) { method = SignIn.KEY }
        if (method == SignIn.KEY) {
            Column(Modifier.padding(start = 56.dp, end = 16.dp, bottom = 12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                OutlinedTextField(
                    key.orEmpty(), { key = it }, label = { Text("Auth key") }, placeholder = { Text("tskey-auth-…") },
                    singleLine = true, visualTransformation = PasswordVisualTransformation(), modifier = Modifier.fillMaxWidth(),
                    isError = k.isNotEmpty() && !keyLooksRight,
                    supportingText = if (k.isNotEmpty() && !keyLooksRight) ({ Text("An auth key starts with tskey-") }) else null,
                )
                Hint(
                    "Make one on a computer: Tailscale admin console → Settings → Keys → Generate auth key. Leave " +
                        "\"Ephemeral\" off; turn \"Pre-approved\" on if your tailnet asks to approve new devices. The key " +
                        "stays on this phone only and is used once.",
                    Modifier,
                )
            }
        }
        GroupDivider()
        MethodRow(
            "Sign in with a browser", "Opens Tailscale's sign-in page (Google, Microsoft, GitHub, …) to approve this phone.",
            selected = method == SignIn.BROWSER,
        ) { method = SignIn.BROWSER }
    }

    Button(
        onClick = {
            scope.launch {
                // The node uses a saved key whenever it needs to log in: the browser way must not leave one behind.
                c.tailnetSecrets.setAuthKey(if (method == SignIn.KEY) k else "")
                setTailnetEnabled(c, true, start)
            }
        },
        enabled = canAdd,
        modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp),
    ) { Text("Add this phone") }

    AdvancedTailnet(s.tailnet, joined = false) { f -> update { it.copy(tailnet = f(it.tailnet)) } }

    Hint(
        "Android runs one VPN at a time: if the Tailscale app is on this phone, turn its VPN off.",
        Modifier.padding(horizontal = 16.dp),
    )
}

@Composable
private fun MethodRow(title: String, subtitle: String, selected: Boolean, onClick: () -> Unit) {
    Row(
        Modifier.fillMaxWidth().clickable(onClick = onClick).padding(horizontal = 4.dp, vertical = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        RadioButton(selected, onClick)
        Column(Modifier.weight(1f).padding(end = 16.dp, top = 6.dp, bottom = 6.dp)) {
            Text(title, style = MaterialTheme.typography.bodyLarge)
            Text(subtitle, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

/** Joined (or being added): on/off, state, devices, sharing, advanced, log out. */
@Composable
private fun TailnetJoined(s: AppSettings, joinedAs: String?, update: ((AppSettings) -> AppSettings) -> Unit) {
    val ctx = LocalContext.current
    val c = ctx.container
    val scope = rememberCoroutineScope()
    val ui by c.tailnet.ui.collectAsState()
    val tunnel by TunnelState.status.collectAsState()
    val t = s.tailnet
    fun edit(f: (TailnetSettings) -> TailnetSettings) = update { it.copy(tailnet = f(it.tailnet)) }
    var confirmLogout by remember { mutableStateOf(false) }
    var logoutError by remember { mutableStateOf<String?>(null) }
    val start = rememberTailnetStart()
    val st = ui.status.takeIf { t.enabled }
    val adding = joinedAs == null

    SettingsGroup {
        val (title, subtitle) = when {
            !t.enabled -> "Off in “${s.chain.name}”" to "In your tailnet as $joinedAs. Turn on to reach your devices (the tailnet is per chain)."
            ui.error != null -> "Couldn't start" to ui.error
            st == null && (tunnel.phase == Phase.DISCONNECTED || tunnel.phase == Phase.ERROR) -> "On in “${s.chain.name}”" to "It starts when ResProxy is on."
            st == null -> "Starting…" to null
            st.running -> "Connected" to listOfNotNull(st.dnsName.substringBefore('.').ifEmpty { null }, st.ips.firstOrNull()).joinToString(" · ")
            st.needsLogin && st.authUrl.isNotEmpty() -> "Waiting for sign-in" to "Finish signing in to Tailscale to add this phone."
            st.needsLogin -> "Waiting for Tailscale" to (st.error.ifEmpty { null } ?: "Checking the auth key…")
            else -> "Connecting…" to st.error.ifEmpty { null }
        }
        if (adding) {
            SettingRow("Adding this phone…", listOfNotNull(title.takeIf { it != "Starting…" }, subtitle).joinToString(" · ").ifEmpty { null })
        } else {
            SwitchRow(title, subtitle, t.enabled) { v -> scope.launch { setTailnetEnabled(c, v, null) } }
        }
        if (st == null && t.enabled && ui.error == null && (tunnel.phase == Phase.DISCONNECTED || tunnel.phase == Phase.ERROR)) {
            Row(Modifier.padding(horizontal = 16.dp, vertical = 4.dp)) { Button(onClick = start) { Text("Turn ResProxy on") } }
        }
        if (st != null && st.needsLogin && st.authUrl.isNotEmpty()) {
            Row(Modifier.padding(horizontal = 16.dp, vertical = 4.dp)) {
                Button(onClick = { openLogin(ctx, st.authUrl) }) { Text("Finish signing in") }
            }
        }
        if (st != null && st.error.isNotEmpty() && !st.running && !st.needsLogin) Hint(st.error)
        if ((tunnel.phase == Phase.TAILNET_ONLY || tunnel.phase == Phase.ERROR) && tunnel.message != null) Hint(tunnel.message!!)
        if (st != null && st.running && st.keyExpiry > 0) {
            GroupDivider()
            SettingRow(
                "Sign-in expires " + DateFormat.getDateInstance().format(Date(st.keyExpiry)),
                "Then add the phone again, or turn off key expiry for it in the Tailscale admin console.",
            )
        }
        if (adding) {
            // Still being added: back to the setup (e.g. to use the other sign-in or fix the key).
            Row(Modifier.padding(horizontal = 8.dp)) {
                TextButton(onClick = { scope.launch { setTailnetEnabled(c, false, null) } }) { Text("Cancel") }
            }
        }
    }

    if (adding) return

    SettingsGroup("Networks your devices share") {
        val routes = st?.routes.orEmpty()
        SwitchRow(
            "Use subnet routes",
            when {
                !t.acceptRoutes -> "Networks other devices share (like your home network behind a subnet router) aren't used"
                routes.isEmpty() -> "Reach networks other devices share, like your home network behind a subnet router. None are shared right now (approve them in the Tailscale admin console)"
                else -> "Reached through the tailnet, with the proxy on or off: " + routes.joinToString(", ")
            },
            t.acceptRoutes,
        ) { v -> edit { it.copy(acceptRoutes = v) } }
    }

    SettingsGroup("Reachable from your tailnet") {
        SwitchRow("Accept connections", "Your devices can open services on this phone that listen on all interfaces (SSH in Termux, Syncthing, …)", t.acceptInbound) { v ->
            edit { it.copy(acceptInbound = v) }
        }
    }

    val notes = buildList {
        add("Your devices are reached directly. Everything else goes through the proxy while it's on, and directly while it's off.")
        if (s.connection.splitMode != SplitMode.ALL) add("While the proxy is on, only apps that use the tunnel (Split tunnelling) can reach tailnet devices.")
        if (s.connection.tunnelMode == TunnelMode.PROXY_ONLY) add("While the proxy is on in proxy-only mode, only apps that use the system proxy reach tailnet devices.")
        add("To stay reachable while the phone sleeps, allow Protection → Run in the background.")
    }
    notes.forEach { Hint(it, Modifier.padding(horizontal = 16.dp)) }

    AdvancedTailnet(t, joined = true, ::edit)

    SettingsGroup {
        SettingRow("Remove this phone from the tailnet", "Logs out and forgets its key. Adding it again makes a new device.", onClick = { confirmLogout = true })
    }
    logoutError?.let { Hint("Removed here, but Tailscale didn't confirm ($it). Delete the device in the admin console if it's still listed.", Modifier.padding(horizontal = 16.dp)) }

    // Last: with the Mullvad add-on the tailnet lists hundreds of nodes.
    if (st != null && st.running) {
        val (mullvad, own) = st.peers.partition { it.mullvad }
        var showMullvad by rememberSaveable { mutableStateOf(false) }
        SettingsGroup("Your devices") {
            if (own.isEmpty()) Hint("No other devices in this tailnet yet.")
            val (online, offline) = own.partition { it.online }
            var showOffline by rememberSaveable { mutableStateOf(false) }
            val shown = online + if (showOffline) offline else emptyList()
            shown.forEachIndexed { i, p ->
                if (i > 0) GroupDivider()
                SettingRow(
                    p.shortName + if (p.online) "" else " · offline",
                    listOfNotNull(p.ips.firstOrNull(), p.os.ifEmpty { null }, p.routes.takeIf { it.isNotEmpty() }?.let { "routes " + it.joinToString(", ") })
                        .joinToString(" · "),
                )
            }
            if (offline.isNotEmpty()) {
                if (shown.isNotEmpty()) GroupDivider()
                SettingRow(
                    if (showOffline) "Hide offline devices" else "Show ${offline.size} offline device" + if (offline.size == 1) "" else "s",
                    onClick = { showOffline = !showOffline },
                    trailing = { Icon(if (showOffline) Icons.Default.ExpandLess else Icons.Default.ExpandMore, null) },
                )
            }
            if (mullvad.isNotEmpty()) {
                if (own.isNotEmpty()) GroupDivider()
                SettingRow("Mullvad exit nodes", "${mullvad.size} from your tailnet's Mullvad add-on", onClick = { showMullvad = true })
            }
        }
        Hint("Apps reach them by name (${own.firstOrNull()?.shortName ?: "laptop"}, or the full name) or by their 100.x address.", Modifier.padding(horizontal = 16.dp))
        if (showMullvad) MullvadPeersDialog(mullvad) { showMullvad = false }
    }

    if (confirmLogout) {
        AlertDialog(
            onDismissRequest = { confirmLogout = false },
            title = { Text("Remove this phone from the tailnet?") },
            text = { Text("It logs out and forgets its key. To use the tailnet again, add it again (auth key or sign-in).") },
            confirmButton = {
                TextButton(onClick = {
                    confirmLogout = false
                    c.appScope.launch { logoutError = c.tailnet.logout() }
                }) { Text("Remove") }
            },
            dismissButton = { TextButton(onClick = { confirmLogout = false }) { Text("Cancel") } },
        )
    }
}

/** The tailnet's Mullvad exit nodes, apart from own devices: a searchable list by name. */
@Composable
private fun MullvadPeersDialog(peers: List<TailnetPeer>, onDismiss: () -> Unit) {
    var query by rememberSaveable { mutableStateOf("") }
    val q = query.trim().lowercase()
    val shown = remember(peers, q) {
        peers.filter { q.isEmpty() || it.shortName.lowercase().contains(q) || it.dnsName.lowercase().contains(q) }.sortedBy { it.shortName }
    }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Mullvad exit nodes") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(
                    query, { query = it }, singleLine = true, modifier = Modifier.fillMaxWidth(),
                    placeholder = { Text("Country or city code, e.g. se-sto") },
                )
                LazyColumn(Modifier.heightIn(max = 420.dp)) {
                    items(shown, key = { it.dnsName.ifEmpty { it.hostname } }) { p ->
                        Column(Modifier.padding(vertical = 6.dp)) {
                            Text(p.shortName + if (p.online) "" else " · offline")
                            p.ips.firstOrNull()?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant) }
                        }
                    }
                }
                Text(
                    "Use one in a chain: Home → Add a hop → Tailnet exit node.",
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        },
        confirmButton = { TextButton(onClick = onDismiss) { Text("Close") } },
    )
}

/** Device name and coordination server: defaults suit almost everyone, so folded away. */
@Composable
private fun AdvancedTailnet(t: TailnetSettings, joined: Boolean, edit: ((TailnetSettings) -> TailnetSettings) -> Unit) {
    var open by rememberSaveable { mutableStateOf(t.hostname.isNotEmpty() || t.controlUrl.isNotEmpty() || t.loopbackPorts.isNotEmpty()) }
    SettingsGroup {
        SettingRow(
            "Advanced",
            if (open) null else "Device name, server" + (if (joined) ", private ports" else "") + ". The defaults are fine for most people.",
            onClick = { open = !open },
            trailing = { Icon(if (open) Icons.Default.ExpandLess else Icons.Default.ExpandMore, null) },
        )
        if (open) {
            Column(Modifier.padding(horizontal = 16.dp, vertical = 8.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                TextSetting("Device name", t.hostname, TailnetController.defaultHostname()) { v -> edit { it.copy(hostname = v.trim()) } }
                Hint("How this phone is listed in your tailnet and the name other devices use for it. Empty: ${TailnetController.defaultHostname()}.", Modifier)
                TextSetting("Coordination server", t.controlUrl, "Tailscale") { v -> edit { it.copy(controlUrl = v.trim()) } }
                Hint(
                    "Leave empty for Tailscale. Only for a self-hosted Headscale server (https://…)." +
                        if (joined) " Changing it moves this phone to a different tailnet." else "",
                    Modifier,
                )
                if (joined) {
                    PortsField(t.loopbackPorts) { ports -> edit { it.copy(loopbackPorts = ports) } }
                    Hint(
                        "Services that listen only on 127.0.0.1 are private to the phone. List a port here only to share it " +
                            "with your tailnet.",
                        Modifier,
                    )
                }
            }
        }
    }
}

@Composable
private fun PortsField(ports: Set<Int>, onChange: (Set<Int>) -> Unit) {
    var text by remember { mutableStateOf(ports.sorted().joinToString(", ")) }
    OutlinedTextField(
        text, { v ->
            text = v.filter { it.isDigit() || it == ',' || it == ' ' }
            onChange(parsePorts(text))
        },
        label = { Text("Also share these 127.0.0.1 ports") }, placeholder = { Text("e.g. 8022, 8384") }, singleLine = true,
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number), modifier = Modifier.fillMaxWidth(),
    )
}

internal fun parsePorts(text: String): Set<Int> =
    text.split(',', ' ').mapNotNull { it.trim().toIntOrNull()?.takeIf { p -> p in 1..65535 } }.toSortedSet()
