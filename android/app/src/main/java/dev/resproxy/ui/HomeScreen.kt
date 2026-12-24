package dev.resproxy.ui

import android.app.Activity
import android.net.VpnService
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.animateContentSize
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ExpandLess
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material.icons.filled.PowerSettingsNew
import androidx.compose.material.icons.filled.Pause
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.RestartAlt
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Shuffle
import androidx.compose.material3.Card
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import dev.resproxy.container
import dev.resproxy.data.VpnExit
import dev.resproxy.data.HopKind
import dev.resproxy.data.chain
import androidx.compose.material3.TextButton
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.ui.text.style.TextAlign
import dev.resproxy.data.Location
import dev.resproxy.data.Provider
import dev.resproxy.data.ProxyType
import dev.resproxy.provider.CatalogSource
import dev.resproxy.provider.LocationCatalog
import kotlinx.coroutines.launch
import dev.resproxy.data.Verdict
import dev.resproxy.reputation.ReputationReport
import dev.resproxy.reputation.SourceResult
import dev.resproxy.vpn.Phase
import dev.resproxy.vpn.TunnelController
import dev.resproxy.vpn.TunnelState
import dev.resproxy.vpn.TunnelStatus

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun HomeScreen(onSettings: () -> Unit, onAccount: (Provider) -> Unit, onVpnSettings: () -> Unit, onTailnetSettings: () -> Unit) {
    val ctx = LocalContext.current
    val c = ctx.container
    val scope = rememberSafeScope()
    val status by TunnelState.status.collectAsState()
    val tailnetUi by c.tailnet.ui.collectAsState()
    val settings by c.settings.settings.collectAsState(initial = null)
    val loadedAccounts by c.accounts.accounts.collectAsState(initial = null)
    val accounts = loadedAccounts.orEmpty()
    val provider = settings?.provider ?: Provider.IPROYAL
    val account = accounts[provider]
    val locations = c.locations(provider)
    val catalog by locations.catalog.collectAsState()

    val vpnProfiles by c.vpn.profiles.collectAsState(initial = emptyList())
    val relays by c.mullvad.relays.collectAsState()
    val mullvadAccount by c.vpn.mullvad.collectAsState(initial = null)
    var pickingVpn by remember { mutableStateOf(false) }
    val balances by c.balances.balances.collectAsState(initial = emptyMap())
    var pickingProduct by remember { mutableStateOf(false) }
    var pickingIp by remember { mutableStateOf(false) }
    /** A change of a kept IP waiting for its two confirmations: (description, action). */
    var confirming by remember { mutableStateOf<Pair<String, () -> Unit>?>(null) }
    val proxyType = settings?.proxyType ?: ProxyType.RESIDENTIAL
    val hasProxy = settings?.chain?.hop(HopKind.PROXY) != null
    val ready = !hasProxy || account?.ready(proxyType) == true

    /** Runs [action] right away, or after two confirmations when it changes a kept IP of a running tunnel. */
    fun guarded(what: String, action: () -> Unit) {
        if (settings?.ipLocked == true && status.isActive) confirming = what to action else action()
    }
    LaunchedEffect(Unit) { runCatching { c.refreshBalances() } }

    LaunchedEffect(provider, account) { locations.refresh(account) }

    val consent = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        if (it.resultCode == Activity.RESULT_OK) TunnelController.connect(ctx)
    }

    fun toggle() {
        when {
            status.isActive -> TunnelController.disconnect(ctx)
            !ready -> onAccount(provider)
            else -> VpnService.prepare(ctx)?.let { consent.launch(it) } ?: TunnelController.connect(ctx)
        }
    }

    fun setLocation(loc: Location) = guarded("Move to ${loc.label}") {
        scope.launch {
            c.settings.update { it.copy(location = loc).restoreSession() }
            TunnelController.applyLocation(ctx)
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("ResProxy") },
                actions = { IconButton(onClick = onSettings) { Icon(Icons.Default.Settings, "Settings") } },
            )
        },
    ) { pad ->
        Column(
            Modifier.fillMaxSize().padding(pad).verticalScroll(rememberScrollState()).padding(horizontal = 16.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Spacer(Modifier.height(16.dp))
            Box(Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
                PowerButton(status, onClick = ::toggle)
                // Restart: rebuilds the whole tunnel; traffic stays blocked until the new exit IP passed.
                if (status.isActive) {
                    IconButton(
                        onClick = { TunnelController.restart(ctx) },
                        modifier = Modifier.align(Alignment.BottomEnd).padding(end = 8.dp),
                    ) {
                        Icon(Icons.Default.RestartAlt, "Restart tunnel", tint = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
            }
            Spacer(Modifier.height(16.dp))
            Text(phaseLabel(status, tailnetUi), style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.SemiBold)
            status.message?.let {
                Text(it, style = MaterialTheme.typography.bodyMedium, color = if (status.phase == Phase.CONNECTED || status.phase == Phase.PAUSED) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error,
                    textAlign = TextAlign.Center, modifier = Modifier.padding(top = 4.dp))
            }
            PauseControls(status)
            Spacer(Modifier.height(20.dp))

            if (loadedAccounts?.isEmpty() == true && hasProxy) {
                WelcomeCard(onAccount)
                TextButton(onClick = {
                    scope.launch { c.settings.update { it.editChain(it.chain.id) { ch -> ch.copy(hops = ch.hops.filter { h -> h.hopKind != HopKind.PROXY }) } } }
                }) { Text("Use a VPN or tailnet exit node without a proxy") }
                return@Column
            }
            settings?.let { s ->
                ChainStrip(s) { ch -> guarded("Switch to the chain “${ch.name}”") { scope.launch { c.settings.update { it.copy(activeChain = ch.id) } } } }
                Spacer(Modifier.height(8.dp))
                RouteCard(s, status, vpnProfiles, relays, balanceLine(s, account, balances[s.provider]), onPickVpn = { pickingVpn = true }, onPickProxy = { pickingProduct = true })
                Spacer(Modifier.height(12.dp))
                if (hasProxy) ProxyCard(s, accounts, onPickProduct = { pickingProduct = true }, onPickIp = { pickingIp = true })
                if (pickingProduct) ProductPickerDialog(s, accounts, balances, onDismiss = { pickingProduct = false }) { p, t ->
                    pickingProduct = false
                    if (p == s.provider && t == s.proxyType) return@ProductPickerDialog
                    guarded("Switch to ${productLabel(p, t)}") {
                        scope.launch {
                            c.settings.switchProvider(p)
                            c.settings.update { it.copy(proxyType = t) }
                            if (accounts[p]?.ready(t) != true) {
                                TunnelController.disconnect(ctx)
                                onAccount(p)
                            } else {
                                TunnelController.applyLocation(ctx)
                            }
                        }
                    }
                }
                if (pickingIp) IpPickerDialog(
                    s, account, balances[provider],
                    onDismiss = { pickingIp = false },
                    onManage = { pickingIp = false; onAccount(provider) },
                ) { picked ->
                    pickingIp = false
                    if (picked.id == s.selectedProxy(account)?.id) return@IpPickerDialog
                    guarded("Switch to ${picked.label}") {
                        scope.launch {
                            c.settings.update { it.copy(proxyId = picked.id) }
                            TunnelController.applyLocation(ctx)
                        }
                    }
                }
                confirming?.let { (what, action) ->
                    ConfirmTwice(what, onConfirm = { confirming = null; action() }, onDismiss = { confirming = null })
                }
                Spacer(Modifier.height(12.dp))
                val hint = when {
                    !ready -> "Set up your ${productLabel(provider, proxyType)} proxies to connect."
                    !locations.canFetch(account) && provider == Provider.IPROYAL ->
                        "Add your IPRoyal API token in Settings → Providers to choose from the list of available cities."
                    !locations.canFetch(account) ->
                        "Add your Geonode login in Settings → Providers to choose from the list of states and cities."
                    else -> null
                }
                val freeText = catalog.source == CatalogSource.BUILT_IN
                // Geonode targets states in every country; IPRoyal only in the US (built-in list).
                if (!hasProxy) Unit
                else if (proxyType == ProxyType.RESIDENTIAL) {
                    LocationCard(s.location, catalog, hint, freeTextCities = freeText,
                        freeTextStates = freeText && provider == Provider.GEONODE, onChange = ::setLocation)
                    Spacer(Modifier.height(12.dp))
                } else if (!ready) {
                    Text(hint.orEmpty(), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    Spacer(Modifier.height(12.dp))
                }
                if (s.chainEnabled) Card(Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(horizontal = 16.dp, vertical = 4.dp)) {
                        val device = mullvadAccount?.device?.name?.takeIf { it.isNotBlank() }
                        val mullvadLine = when {
                            device != null -> "Mullvad device: $device"
                            mullvadAccount?.signedOut == true -> "Signed out of Mullvad — log in in Settings → VPN"
                            else -> null
                        }
                        if (VpnExit.parse(s.vpnExit) is VpnExit.Mullvad && mullvadLine != null) {
                            Text(mullvadLine, style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(vertical = 8.dp))
                        }
                    }
                }
                if (s.chainEnabled) Spacer(Modifier.height(12.dp))
                TailnetCard(s.tailnet, onOpen = onTailnetSettings)
                if (pickingVpn) VpnPickerDialog(
                    s,
                    onDismiss = { pickingVpn = false },
                    onManage = { pickingVpn = false; onVpnSettings() },
                ) { enabled, exit ->
                    pickingVpn = false
                    scope.launch { c.settings.update { it.copy(chainEnabled = enabled, vpnExit = exit) } }
                }
            }

            if (settings?.wasConnected == true) {
                Spacer(Modifier.height(12.dp))
                BackgroundUseCard()
            }
            if (status.isActive) {
                Spacer(Modifier.height(12.dp))
                ConnectionCard(status)
                Spacer(Modifier.height(12.dp))
                ReputationCard(status.report, status.checking, status.rotationAttempt)
                Spacer(Modifier.height(12.dp))
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    FilledTonalButton(
                        onClick = { guarded("Get a new IP") { TunnelController.rotate(ctx) } },
                        enabled = hasProxy && (status.phase == Phase.CONNECTED || status.phase == Phase.PROXY_DOWN),
                        modifier = Modifier.weight(1f),
                    ) { Icon(Icons.Default.Shuffle, null); Spacer(Modifier.width(8.dp)); Text("New IP") }
                    FilledTonalButton(
                        onClick = { TunnelController.recheck(ctx) },
                        enabled = !status.checking && status.phase == Phase.CONNECTED,
                        modifier = Modifier.weight(1f),
                    ) { Icon(Icons.Default.Refresh, null); Spacer(Modifier.width(8.dp)); Text("Re-check") }
                }
            }
            Spacer(Modifier.height(24.dp))
        }
    }
}

private val PROVIDERS = Provider.shown

/** First run: set up a provider account, or bring everything over from another profile/phone. */
@Composable
private fun WelcomeCard(onAccount: (Provider) -> Unit) {
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Text("Get started", style = MaterialTheme.typography.titleMedium)
            Text("Add your proxy provider:", style = MaterialTheme.typography.bodyMedium)
            PROVIDERS.forEach { p ->
                FilledTonalButton(onClick = { onAccount(p) }, modifier = Modifier.fillMaxWidth()) {
                    Text(p.label + " · " + p.types.joinToString(", ") { if (it == ProxyType.ISP) "ISP" else it.label.lowercase() })
                }
            }
            HorizontalDivider()
            Text("Or import a backup from another profile or phone:", style = MaterialTheme.typography.bodyMedium)
            BackupSection(importOnly = true)
            HorizontalDivider()
            Text("Or push the setup from another ResProxy on this Wi-Fi (there: Settings → Backup & transfer → Push to other devices):",
                style = MaterialTheme.typography.bodyMedium)
            AcceptConfigsRow()
        }
    }
}

private enum class Picking { COUNTRY, STATE, CITY }

@Composable
private fun LocationCard(
    loc: Location,
    catalog: LocationCatalog,
    hint: String?,
    freeTextCities: Boolean,
    freeTextStates: Boolean,
    onChange: (Location) -> Unit,
) {
    var picking by remember { mutableStateOf<Picking?>(null) }
    val country = catalog.country(loc.country)
    val state = country?.states?.firstOrNull { it.code == loc.state }
    // A city can be picked without a state: then offer every city in the country.
    val cities = state?.cities?.takeIf { it.isNotEmpty() }
        ?: country?.let { c -> (c.cities + c.states.flatMap { it.cities }).distinctBy { it.code }.sortedBy { it.name } }.orEmpty()

    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(horizontal = 16.dp, vertical = 8.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text("Location", style = MaterialTheme.typography.labelMedium, modifier = Modifier.weight(1f).padding(top = 8.dp))
                if (catalog.loading) CircularProgressIndicator(Modifier.size(14.dp), strokeWidth = 2.dp)
            }
            PickerRow("Country", if (loc.country.isEmpty()) "Any country" else "${flagEmoji(loc.country)}  ${loc.countryName}") {
                picking = Picking.COUNTRY
            }
            if (loc.country.isNotEmpty() && (country?.states?.isNotEmpty() == true || loc.state.isNotEmpty() || freeTextStates)) {
                PickerRow("State", loc.stateName.ifEmpty { "Any state" }) { picking = Picking.STATE }
            }
            if (loc.country.isNotEmpty()) {
                PickerRow("City", loc.cityName.ifEmpty { "Any city" }) { picking = Picking.CITY }
            }
            (catalog.error ?: hint)?.let { Text(it, style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(bottom = 8.dp)) }
        }
    }

    when (picking) {
        Picking.COUNTRY -> PlacePickerDialog("Country", "Any country", catalog.countries, allowCustom = false, showFlags = true,
            onDismiss = { picking = null }) { p ->
            picking = null
            onChange(Location(country = p?.code.orEmpty(), countryName = p?.name.orEmpty()))
        }
        Picking.STATE -> PlacePickerDialog("State", "Any state", country?.states.orEmpty(), allowCustom = freeTextStates,
            onDismiss = { picking = null }) { p ->
            picking = null
            onChange(loc.copy(state = p?.code.orEmpty(), stateName = p?.name.orEmpty(), city = "", cityName = ""))
        }
        Picking.CITY -> PlacePickerDialog("City", "Any city", cities, allowCustom = cities.isEmpty() || freeTextCities,
            onDismiss = { picking = null }) { p ->
            picking = null
            onChange(loc.copy(city = p?.code.orEmpty(), cityName = p?.name.orEmpty()))
        }
        null -> Unit
    }
}

/** Light Direct: what the tailnet is doing, since it is all that goes through the VPN (S11). */
internal fun directLabel(t: dev.resproxy.vpn.TailnetUi): String = when {
    !t.enabled -> "Direct"
    t.running && t.status?.running == true -> "Direct · tailnet on"
    else -> "Direct · tailnet connecting…"
}

@Composable
private fun PowerButton(status: TunnelStatus, onClick: () -> Unit) {
    val target = when (status.phase) {
        Phase.CONNECTED -> if (status.trafficBlocked) StatusColors.pending else StatusColors.connected
        Phase.CONNECTING, Phase.ROTATING -> StatusColors.pending
        Phase.PROXY_DOWN, Phase.ERROR -> StatusColors.down
        Phase.DISCONNECTED, Phase.TAILNET_ONLY -> StatusColors.idle
        Phase.PAUSED -> StatusColors.pending
    }
    val color by animateColorAsState(target, label = "power")
    Box(contentAlignment = Alignment.Center) {
        Surface(
            onClick = onClick,
            shape = CircleShape,
            color = color.copy(alpha = 0.15f),
            modifier = Modifier.size(200.dp),
        ) {
            Box(contentAlignment = Alignment.Center) {
                Box(Modifier.size(150.dp).background(color, CircleShape), contentAlignment = Alignment.Center) {
                    Icon(Icons.Default.PowerSettingsNew, "Connect", tint = Color.White, modifier = Modifier.size(72.dp))
                }
            }
        }
        if (status.phase == Phase.CONNECTING || status.phase == Phase.ROTATING) {
            CircularProgressIndicator(Modifier.size(200.dp), color = color, strokeWidth = 4.dp)
        }
    }
}

/** Pause for a while (only while connected), or Resume while paused. The power button also ends a pause. */
@Composable
private fun PauseControls(status: TunnelStatus) {
    val ctx = LocalContext.current
    var menu by remember { mutableStateOf(false) }
    when {
        status.phase == Phase.PAUSED -> TextButton(onClick = { TunnelController.unpause(ctx) }) { Text("Resume now") }
        status.isActive -> Box {
            TextButton(onClick = { menu = true }) { Icon(Icons.Default.Pause, null); Spacer(Modifier.width(6.dp)); Text("Pause") }
            DropdownMenu(menu, { menu = false }) {
                dev.resproxy.vpn.Pause.CHOICES.forEach { m ->
                    DropdownMenuItem(text = { Text(if (m < 60) "$m minutes" else "${m / 60} hour") }, onClick = {
                        menu = false
                        TunnelController.pause(ctx, m)
                    })
                }
            }
        }
    }
}

internal fun phaseLabel(s: TunnelStatus, tailnet: dev.resproxy.vpn.TailnetUi) = when (s.phase) {
    // The power button is the proxy's; the tailnet has its own card.
    Phase.DISCONNECTED, Phase.TAILNET_ONLY -> "Not connected"
    Phase.CONNECTING -> "Connecting…"
    Phase.CONNECTED -> if (s.light) directLabel(tailnet) else if (!s.trafficBlocked) "Connected" else if (s.checking) "Checking IP · traffic blocked" else "Traffic blocked"
    Phase.ROTATING -> "Getting a new IP…"
    Phase.PROXY_DOWN -> if (s.direct) "Proxy down · apps go direct" else "Proxy down · traffic blocked"
    Phase.ERROR -> "Connection failed"
    Phase.PAUSED -> "Paused" + (s.pausedUntil?.let { " until " + java.text.DateFormat.getTimeInstance(java.text.DateFormat.SHORT).format(java.util.Date(it)) } ?: "")
}

@Composable
private fun ConnectionCard(s: TunnelStatus) {
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp)) {
            Text(if (s.light) "Your IP" else "Exit IP", style = MaterialTheme.typography.labelMedium)
            Text(s.exitIp ?: if (s.checking) "Detecting…" else "—", style = MaterialTheme.typography.headlineSmall, fontFamily = FontFamily.Monospace)
            s.report?.geo?.let { g ->
                val place = listOfNotNull(g.city, g.region, g.country).distinct().joinToString(", ")
                if (place.isNotEmpty()) Text("${flagEmoji(g.countryCode)} $place", style = MaterialTheme.typography.bodyMedium)
                val net = listOfNotNull(g.isp, g.asn, g.connectionType).joinToString(" · ")
                if (net.isNotEmpty()) Text(net, style = MaterialTheme.typography.bodySmall)
            }
            s.ipWarning?.let {
                Text(if (s.light) "Your network's ${it.replaceFirstChar(Char::lowercase)}" else "$it — traffic goes anyway (warn only)", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
            }
            s.exitName?.let {
                Text("Through exit node: $it", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.primary)
            }
            s.chainName?.let {
                Text("Through VPN: $it", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.primary)
            }
            if (s.light) {
                Text("Apps use this network directly. Only the tailnet goes through ResProxy; the IP is checked after every network switch.",
                    style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(top = 8.dp))
                return@Column
            }
            HorizontalDivider(Modifier.padding(vertical = 12.dp))
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                Stat("↓ Down", "${formatBytes(s.downBps)}/s")
                Stat("↑ Up", "${formatBytes(s.upBps)}/s")
                Stat("Session", formatBytes(s.sessionDown + s.sessionUp))
            }
            Spacer(Modifier.height(10.dp))
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                if (s.chainName != null) Stat("Ping to VPN", s.vpnPingMs?.let { "$it ms" } ?: "—")
                if (s.proxyPingMs != null || s.exitName == null) Stat(if (s.chainName != null) "Ping to proxy (via VPN)" else "Ping to proxy", s.proxyPingMs?.let { "$it ms" } ?: "—")
                if (s.repairs > 0) Stat("Auto-repairs", s.repairs.toString())
            }
        }
    }
}

@Composable
private fun Stat(label: String, value: String) {
    Column {
        Text(label, style = MaterialTheme.typography.labelSmall)
        Text(value, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)
    }
}

@Composable
private fun ReputationCard(report: ReputationReport?, checking: Boolean, attempt: Int) {
    var expanded by rememberSaveable { mutableStateOf(false) }
    Card(Modifier.fillMaxWidth().animateContentSize()) {
        Column(Modifier.padding(16.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text("IP reputation", style = MaterialTheme.typography.labelMedium, modifier = Modifier.weight(1f))
                if (checking) {
                    CircularProgressIndicator(Modifier.size(16.dp), strokeWidth = 2.dp)
                    if (attempt > 0) Text("  rotation $attempt", style = MaterialTheme.typography.labelSmall)
                }
            }
            if (report == null) {
                Text(if (checking) "Checking…" else "Not checked yet", style = MaterialTheme.typography.titleMedium)
                return@Column
            }
            Spacer(Modifier.height(6.dp))
            Surface(color = verdictColor(report.verdict), shape = RoundedCornerShape(50)) {
                Text(
                    verdictLabel(report.verdict), color = Color.White, fontWeight = FontWeight.Bold,
                    modifier = Modifier.padding(horizontal = 14.dp, vertical = 6.dp),
                )
            }
            Spacer(Modifier.height(8.dp))
            if (report.reasons.isEmpty() && report.verdict == Verdict.CLEAN) {
                Text("No abuse reports, blacklist hits or datacenter flags.", style = MaterialTheme.typography.bodyMedium)
            }
            report.reasons.forEach { r ->
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Box(Modifier.size(8.dp).background(verdictColor(r.verdict), CircleShape))
                    Spacer(Modifier.width(8.dp))
                    Text(r.text, style = MaterialTheme.typography.bodyMedium)
                }
            }
            if (report.proxyFlags > 0) {
                Text(
                    "Detected as proxy by ${report.proxyFlags} source(s) — normal for residential proxies",
                    style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(top = 6.dp),
                )
            }
            Row(
                Modifier.fillMaxWidth().clickable { expanded = !expanded }.padding(top = 8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                val ok = report.results.count { it.ok }
                Text("$ok/${report.results.size} sources answered", style = MaterialTheme.typography.labelMedium, modifier = Modifier.weight(1f))
                Icon(if (expanded) Icons.Default.ExpandLess else Icons.Default.ExpandMore, null)
            }
            if (expanded) report.results.forEach { SourceRow(it) }
        }
    }
}

@Composable
private fun SourceRow(r: SourceResult) {
    Column(Modifier.fillMaxWidth().padding(vertical = 4.dp)) {
        Text(r.source.label, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)
        Text(
            describe(r), style = MaterialTheme.typography.bodySmall,
            color = if (r.ok) MaterialTheme.colorScheme.onSurfaceVariant else MaterialTheme.colorScheme.error,
        )
    }
}

private fun describe(r: SourceResult): String {
    if (!r.ok) return "Unavailable: ${r.error}"
    val parts = buildList {
        r.listed?.let { add(if (it) "LISTED" else "not listed") }
        r.score?.let { add("score $it") }
        r.riskLabel?.let { add("risk $it") }
        r.reports?.let { add("$it reports") }
        if (r.proxy == true) add("proxy")
        if (r.vpn == true) add("VPN")
        if (r.tor == true) add("Tor")
        if (r.datacenter == true) add("datacenter")
        if (r.abuser == true) add("abuser")
        if (r.recentAbuse == true) add("recent abuse")
        r.connectionType?.let { add(it) }
        r.note?.let { add(it) }
    }
    return parts.joinToString(" · ").ifEmpty { "no flags" }
}
