package dev.resproxy.ui

// Home's chains (shared/FORMAT.md → Chains), as on iOS (ios/App/ChainViews.swift): the saved chains as chips (switch,
// new, rename, duplicate, share, reorder, delete) and the active chain's route, Phone → hops → Internet, each hop editable and
// removable, with what a bad IP does. Hops edited through the legacy pickers (proxy, location, VPN) reach the active
// chain through SettingsRepository's reconcile.

import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.KeyboardArrowDown
import androidx.compose.material.icons.filled.KeyboardArrowUp
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Card
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import dev.resproxy.container
import dev.resproxy.data.AppSettings
import dev.resproxy.data.tailnetNeeded
import dev.resproxy.data.Chain
import dev.resproxy.data.Hop
import dev.resproxy.data.HopKind
import dev.resproxy.net.MullvadRelay
import dev.resproxy.data.ProxyType
import dev.resproxy.data.VpnProfile
import dev.resproxy.data.chain
import dev.resproxy.data.dnsAddresses
import dev.resproxy.data.dnsLabel
import dev.resproxy.net.ExitGroup
import dev.resproxy.net.TailnetExitNode
import dev.resproxy.vpn.TunnelStatus
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** Saved chains: tap to switch (through [onSwitch], which may ask first when the IP is kept), ⋮ for the rest. */
@Composable
fun ChainStrip(s: AppSettings, onSwitch: (Chain) -> Unit) {
    val c = LocalContext.current.container
    val scope = rememberSafeScope()
    var menu by remember { mutableStateOf(false) }
    var renaming by remember { mutableStateOf<Chain?>(null) }
    var deleting by remember { mutableStateOf<Chain?>(null) }
    var sharing by remember { mutableStateOf<Chain?>(null) }
    var reordering by remember { mutableStateOf(false) }
    val active = s.chain
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Row(Modifier.weight(1f).horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            s.chains.forEach { ch ->
                FilterChip(selected = ch.id == active.id, onClick = { if (ch.id != active.id) onSwitch(ch) },
                    label = { Text(ch.name.ifEmpty { "Unnamed" }) })
            }
        }
        Column {
            IconButton(onClick = { menu = true }) { Icon(Icons.Default.MoreVert, "Chains") }
            DropdownMenu(expanded = menu, onDismissRequest = { menu = false }) {
                DropdownMenuItem(text = { Text("New chain") }, onClick = {
                    menu = false
                    scope.launch { c.settings.update { it.addChain(null) } }
                })
                DropdownMenuItem(text = { Text("Duplicate “${active.name}”") }, onClick = {
                    menu = false
                    scope.launch { c.settings.update { it.addChain(active.id) } }
                })
                DropdownMenuItem(text = { Text("Rename…") }, onClick = { menu = false; renaming = active })
                DropdownMenuItem(text = { Text("Share…") }, onClick = { menu = false; sharing = active })
                if (s.chains.size > 1) DropdownMenuItem(text = { Text("Reorder…") }, onClick = { menu = false; reordering = true })
                if (s.chains.size > 1) DropdownMenuItem(text = { Text("Delete…") }, onClick = { menu = false; deleting = active })
            }
        }
    }
    sharing?.let { ch -> ShareChainDialog(s, ch) { sharing = null } }
    if (reordering) {
        var order by remember { mutableStateOf(s.chains) }
        AlertDialog(
            onDismissRequest = { reordering = false },
            title = { Text("Reorder chains") },
            text = {
                LazyColumn {
                    items(order.size) { i ->
                        val ch = order[i]
                        fun move(to: Int) { order = order.toMutableList().apply { add(to, removeAt(i)) } }
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Text(ch.name.ifEmpty { "Unnamed" } + if (ch.id == active.id) " (in use)" else "", Modifier.weight(1f))
                            IconButton(enabled = i > 0, onClick = { move(i - 1) }) { Icon(Icons.Default.KeyboardArrowUp, "Move up") }
                            IconButton(enabled = i < order.size - 1, onClick = { move(i + 1) }) {
                                Icon(Icons.Default.KeyboardArrowDown, "Move down")
                            }
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    reordering = false
                    val ids = order.map { it.id }
                    scope.launch { c.settings.update { it.orderChains(ids) } }
                }) { Text("Save") }
            },
            dismissButton = { TextButton(onClick = { reordering = false }) { Text("Cancel") } },
        )
    }
    renaming?.let { ch ->
        var name by remember(ch.id) { mutableStateOf(ch.name) }
        AlertDialog(
            onDismissRequest = { renaming = null },
            title = { Text("Rename chain") },
            text = { OutlinedTextField(name, { name = it }, singleLine = true, label = { Text("Name") }) },
            confirmButton = {
                TextButton(enabled = name.isNotBlank(), onClick = {
                    renaming = null
                    scope.launch { c.settings.update { it.editChain(ch.id) { x -> x.copy(name = name.trim()) } } }
                }) { Text("Save") }
            },
            dismissButton = { TextButton(onClick = { renaming = null }) { Text("Cancel") } },
        )
    }
    deleting?.let { ch ->
        AlertDialog(
            onDismissRequest = { deleting = null },
            title = { Text("Delete “${ch.name}”?") },
            text = { Text("Site rules that send sites to this chain stop applying: those sites use the active chain again.") },
            confirmButton = {
                TextButton(onClick = {
                    deleting = null
                    scope.launch { c.settings.update { it.deleteChain(ch.id) } }
                }) { Text("Delete") }
            },
            dismissButton = { TextButton(onClick = { deleting = null }) { Text("Cancel") } },
        )
    }
}

/**
 * The active chain's route: Phone → hops → Internet. Tapping a hop opens its picker ([onPickVpn], [onPickProxy]; exit
 * nodes here), × removes it, "Add a hop" offers the kinds that fit.
 */
@Composable
fun RouteCard(
    s: AppSettings,
    status: TunnelStatus,
    profiles: List<VpnProfile>,
    relays: List<MullvadRelay>,
    /** Under the proxy: its expiry or the traffic left. */
    proxyNote: String?,
    onPickVpn: () -> Unit,
    onPickProxy: () -> Unit,
) {
    val c = LocalContext.current.container
    val scope = rememberSafeScope()
    val chain = s.chain
    var adding by remember { mutableStateOf(false) }
    var pickingExit by remember { mutableStateOf(false) }
    var pickingDns by remember { mutableStateOf(false) }
    val joined by c.tailnet.joined.collectAsState()

    fun edit(f: (Chain) -> Chain) = scope.launch { c.settings.update { it.editChain(it.chain.id, f) } }
    fun remove(k: HopKind) = edit { ch -> ch.copy(hops = ch.hops.filter { it.hopKind != k }) }

    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(horizontal = 16.dp, vertical = 4.dp)) {
            Text("Route", style = MaterialTheme.typography.labelMedium, modifier = Modifier.padding(top = 8.dp))
            Text("Phone", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(vertical = 4.dp))
            chain.hops.forEach { h ->
                when (h.hopKind) {
                    HopKind.EXIT -> HopRow("↓ Exit node", h.exitNodeName.ifEmpty { h.exitNode },
                        missing = joined == null, onClick = { pickingExit = true }, onRemove = { remove(HopKind.EXIT) })
                    HopKind.VPN -> {
                        val label = vpnLabel(s, profiles, relays)
                        HopRow("↓ VPN", label, missing = label == "Removed profile", onClick = onPickVpn, onRemove = { remove(HopKind.VPN) })
                    }
                    HopKind.PROXY -> {
                        val place = if (h.proxyType == ProxyType.RESIDENTIAL) " · " + h.location.label else ""
                        HopRow("↓ Proxy", productLabel(h.provider, h.proxyType) + place, missing = false, onClick = onPickProxy,
                            onRemove = { remove(HopKind.PROXY) })
                        proxyNote?.let {
                            Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier.padding(bottom = 8.dp))
                        }
                    }
                    null -> Unit
                }
            }
            Text(if (chain.hops.isEmpty()) "↓ Internet (direct, this phone's own IP)" else "↓ Internet",
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(vertical = 4.dp))
            if (chain.hops.isEmpty()) {
                val why = listOfNotNull(
                    "this chain's DNS servers".takeIf { s.dnsAddresses(chain).let { it.isNotEmpty() && it != listOf("tailnet") } },
                    "site rules".takeIf { s.rules.any { it.enabled && it.match.isNotEmpty() } },
                )
                Text(if (why.isNotEmpty()) "All traffic goes through ResProxy because of ${why.joinToString(" and ")}. With Automatic or Tailnet DNS and no site rules it wouldn't."
                     else if (!s.tailnetNeeded) "Nothing goes through ResProxy. Apps use this network directly; its IP is still checked."
                     else "Only the tailnet goes through ResProxy. Apps use this network directly; its IP is still checked." +
                        (if (s.dnsAddresses(chain).isEmpty()) "" else " Names go to the tailnet's DNS servers."),
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            val kinds = addable(chain)
            if (kinds.isNotEmpty()) Column {
                TextButton(onClick = { adding = true }) { Icon(Icons.Default.Add, null); Text(" Add a hop") }
                DropdownMenu(expanded = adding, onDismissRequest = { adding = false }) {
                    kinds.forEach { k ->
                        DropdownMenuItem(text = { Text(hopKindLabel(k)) }, onClick = {
                            adding = false
                            when (k) {
                                HopKind.EXIT -> pickingExit = true
                                HopKind.VPN -> onPickVpn()
                                HopKind.PROXY -> edit { ch -> ch.copy(hops = ch.hops + Hop.proxy(s.provider, s.proxyType, s.proxyId, s.location)) }
                            }
                        })
                    }
                }
            }
            // The tailnet runs while this chain is the active one (and ResProxy is on); an exit node needs it.
            Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                Column(Modifier.weight(1f).padding(vertical = 8.dp)) {
                    Text("Tailnet", style = MaterialTheme.typography.bodyLarge)
                    val note = when {
                        chain.hop(HopKind.EXIT) != null -> "On for the exit node"
                        joined == null && chain.usesTailnet -> "Joins when ResProxy is on (Settings → Tailnet)"
                        !chain.usesTailnet && s.tailnetNeeded -> "Runs anyway: a site rule's chain uses it"
                        else -> null
                    }
                    note?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant) }
                }
                Switch(chain.usesTailnet, { v -> edit { it.copy(tailnet = v) } }, enabled = chain.hop(HopKind.EXIT) == null)
            }
            PickerRow("DNS", s.dnsLabel(chain.dns)) { pickingDns = true }
            if (chain.hops.lastOrNull()?.hopKind == HopKind.PROXY) {
                Text("If the IP fails the check", style = MaterialTheme.typography.labelMedium, modifier = Modifier.padding(top = 4.dp))
                Choice(listOf("BLOCK", "WARN"), chain.badIpAction.ifEmpty { "BLOCK" },
                    label = { if (it == "WARN") "Warn only" else "Block traffic" }) { a -> edit { it.copy(badIpAction = a) } }
            } else {
                Text("Nothing here can change this exit's IP, so a bad IP only shows a warning.",
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(vertical = 8.dp))
            }
            if (chain.hop(HopKind.EXIT) != null && joined == null) {
                Text("Set up the tailnet (Settings → Tailnet) to use an exit node.", style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error, modifier = Modifier.padding(bottom = 8.dp))
            }
        }
    }
    if (pickingDns) DnsPickerDialog(s, chain.dns, allowDefault = true, onDismiss = { pickingDns = false }) { d ->
        pickingDns = false
        edit { it.copy(dns = d) }
    }
    if (pickingExit) ExitNodePickerDialog(chain.hop(HopKind.EXIT)?.exitNode.orEmpty(), onDismiss = { pickingExit = false }) { n ->
        pickingExit = false
        // VPN + exit node isn't supported yet: an exit node replaces the VPN hop.
        edit { ch -> ch.copy(hops = listOf(Hop.exit(n.id, n.label)) + ch.hops.filter { it.hopKind != HopKind.EXIT && it.hopKind != HopKind.VPN }) }
    }
}

@Composable
private fun HopRow(title: String, value: String, missing: Boolean, onClick: () -> Unit, onRemove: () -> Unit) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            PickerRow(title, value, onClick = onClick)
        }
        IconButton(onClick = onRemove) {
            Icon(Icons.Default.Close, "Remove", tint = if (missing) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

private fun hopKindLabel(k: HopKind) = when (k) {
    HopKind.EXIT -> "Tailnet exit node"
    HopKind.VPN -> "VPN"
    HopKind.PROXY -> "Proxy"
}

/** Kinds that can be added: each once, exit node and VPN not together (not supported yet). */
private fun addable(c: Chain): List<HopKind> = HopKind.entries.filter { k ->
    c.hop(k) == null && when (k) {
        HopKind.EXIT -> c.hop(HopKind.VPN) == null
        HopKind.VPN -> c.hop(HopKind.EXIT) == null
        HopKind.PROXY -> true
    }
}

private const val MULLVAD = "\u0000mullvad"

/** Devices this node can use as its exit node: Mullvad's behind one row (countries, then cities), then own devices. */
@Composable
fun ExitNodePickerDialog(selected: String, onDismiss: () -> Unit, onPick: (TailnetExitNode) -> Unit) {
    val c = LocalContext.current.container
    var nodes by remember { mutableStateOf<List<TailnetExitNode>?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    // null = the main list, MULLVAD = Mullvad's countries, else a country's name (its cities).
    var page by remember { mutableStateOf<String?>(null) }
    LaunchedEffect(Unit) {
        withContext(Dispatchers.IO) { runCatching { c.tailnet.exitNodes() } }
            .onSuccess { nodes = it }
            .onFailure { error = (it.message ?: "Couldn't list exit nodes") + if (!c.tailnet.ui.value.running) ". Turn the tailnet on in Settings → Tailnet." else "" }
    }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Exit node") },
        text = {
            val list = nodes
            when {
                error != null -> Text(error.orEmpty())
                list == null -> CircularProgressIndicator()
                list.isEmpty() -> Text("No device in your tailnet offers itself as an exit node.")
                // As in Tailscale's app: Mullvad (hundreds of nodes) behind one row, then countries, then cities.
                else -> LazyColumn {
                    val own = list.filter { !it.mullvad }
                    val mullvad = list.filter { it.mullvad }
                    val country = page?.let { p -> ExitGroup.countries(mullvad).firstOrNull { it.name == p } }
                    when {
                        page == null -> {
                            if (mullvad.isNotEmpty()) item {
                                val cur = mullvad.firstOrNull { it.id == selected }
                                PickRow("Mullvad", cur?.let { it.label + " · in use" }
                                    ?: "${mullvad.map { it.country }.toSet().size} countries, ${mullvad.size} exit nodes",
                                    selected = false, trailing = { Text("›", style = MaterialTheme.typography.titleLarge) }) { page = MULLVAD }
                            }
                            if (own.isNotEmpty()) item { GroupLabel("Your exit nodes") }
                            items(own, key = { it.id }) { n ->
                                PickRow(n.label, if (n.online) n.os.ifEmpty { null } else "Offline", selected = n.id == selected) {
                                    if (n.online || n.id == selected) onPick(n)
                                }
                            }
                        }
                        page == MULLVAD || country == null -> {
                            item { PickRow("‹ Exit nodes", null, selected = false) { page = null } }
                            items(ExitGroup.countries(mullvad), key = { it.name }) { g ->
                                val online = g.nodes.count { it.online }
                                val cities = g.nodes.map { it.city }.toSet().size
                                PickRow((ExitGroup.flag(g.code) + " " + g.name).trim(),
                                    (if (cities == 1) "1 city" else "$cities cities") + " · " + (if (online == 0) "offline" else "$online online"),
                                    selected = g.nodes.any { it.id == selected }) { if (online > 0) page = g.name }
                            }
                        }
                        else -> {
                            item { PickRow("‹ Mullvad", null, selected = false) { page = MULLVAD } }
                            country.best?.takeIf { it.online }?.let { b ->
                                item {
                                    PickRow("Best in ${country.name}", listOf(b.city, b.name).filter { it.isNotEmpty() }.joinToString(" · "),
                                        selected = false) { onPick(b) }
                                }
                            }
                            item { GroupLabel("Cities") }
                            items(ExitGroup.cities(country.nodes), key = { it.name }) { city ->
                                val b = city.best ?: return@items
                                val detail = if (city.nodes.size == 1) b.name else "${city.nodes.size} nodes · ${b.name}"
                                PickRow(city.name, if (b.online) detail else "$detail · offline",
                                    selected = city.nodes.any { it.id == selected }) { if (b.online) onPick(b) }
                            }
                        }
                    }
                }
            }
        },
        confirmButton = { TextButton(onClick = onDismiss) { Text("Close") } },
    )
}

/** Applies [f] to chain [id], hops re-validated (each kind once, nothing after the proxy). */
fun AppSettings.editChain(id: String, f: (Chain) -> Chain): AppSettings =
    copy(chains = chains.map { if (it.id == id) f(it).let { n -> n.copy(hops = Chain.valid(n.hops)) } else it })

/** A copy of [id] (or a new chain like the active one when null), selected. */
fun AppSettings.addChain(id: String?): AppSettings {
    val src = chains.firstOrNull { it.id == id } ?: chain
    var n = 1
    while (chains.any { it.name == "Chain ${chains.size + n}" }) n++
    val c = Chain(name = if (id == null) "Chain ${chains.size + n}" else src.name + " copy", hops = src.hops, dns = src.dns,
        // The source's own tailnet setting: left out, it was filled from the global switch, which can be on for
        // another chain (one a site rule uses).
        badIpAction = src.badIpAction, tailnet = src.tailnet)
    return copy(chains = chains + c, activeChain = c.id)
}

/** Puts the chains in this order (the chips', the backup's); ids not given keep their place after them. */
fun AppSettings.orderChains(ids: List<String>): AppSettings {
    val rank = ids.withIndex().associate { it.value to it.index }
    return copy(chains = chains.withIndex().sortedBy { rank[it.value.id] ?: (ids.size + it.index) }.map { it.value })
}

/** Never the last one. */
fun AppSettings.deleteChain(id: String): AppSettings {
    if (chains.size <= 1) return this
    val rest = chains.filter { it.id != id }
    return copy(chains = rest, activeChain = if (activeChain == id) rest[0].id else activeChain)
}
