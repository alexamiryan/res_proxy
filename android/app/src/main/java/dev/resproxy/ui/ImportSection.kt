package dev.resproxy.ui

// Settings → Import and the chain Share dialog (shared/FORMAT.md → Chain links), as iOS's App/ImportViews.swift: paste
// text, open a file or follow a resproxy://chain link (the camera app opens scanned QR codes as links); preview, then
// save a VPN profile, add proxies to an account, add a chain or open the backup import.

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.graphics.Bitmap
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Checkbox
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel
import dev.resproxy.container
import dev.resproxy.data.AppSettings
import dev.resproxy.data.Chain
import dev.resproxy.data.ChainShare
import dev.resproxy.data.HopKind
import dev.resproxy.data.ImportContent
import dev.resproxy.data.Importer
import dev.resproxy.data.Provider
import dev.resproxy.data.ProxyType
import dev.resproxy.data.VpnExit
import dev.resproxy.data.VpnProfile
import dev.resproxy.data.dnsLabel
import dev.resproxy.data.importChain
import dev.resproxy.data.shareChain
import dev.resproxy.provider.Providers
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** A link or text the app was opened with, waiting for the Import page. */
object IncomingImport {
    val text = MutableStateFlow<String?>(null)
}

@Composable
fun ImportSettings(s: AppSettings) {
    val ctx = LocalContext.current
    val c = ctx.container
    val scope = rememberCoroutineScope()
    val incoming by IncomingImport.text.collectAsState()
    var text by remember { mutableStateOf("") }
    var fileName by remember { mutableStateOf("") }
    var content by remember { mutableStateOf<ImportContent?>(null) }
    var done by remember { mutableStateOf<String?>(null) }

    fun take(t: String, name: String = "") {
        text = t; fileName = name; done = null
        content = Importer.classify(t, name)
    }
    LaunchedEffect(incoming) { incoming?.let { take(it); IncomingImport.text.value = null } }
    val openFile = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            val t = withContext(Dispatchers.IO) { runCatching { ctx.contentResolver.openInputStream(uri)?.use { it.readBytes().decodeToString() } }.getOrNull() }
            val name = uri.lastPathSegment?.substringAfterLast('/')?.substringBeforeLast('.').orEmpty()
            take(t.orEmpty(), name)
        }
    }

    SettingsGroup {
        Hint("A chain link, a WireGuard config, proxy lines (host:port:user:pass) or a backup. Scan a chain's QR code with " +
            "the camera app: it opens here.")
        Column(Modifier.padding(horizontal = 16.dp, vertical = 8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedTextField(text, { take(it) }, label = { Text("Paste here") }, minLines = 3, maxLines = 8, modifier = Modifier.fillMaxWidth())
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(onClick = {
                    val clip = ctx.getSystemService(ClipboardManager::class.java).primaryClip
                    take(clip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.coerceToText(ctx)?.toString().orEmpty())
                }) { Text("Paste") }
                OutlinedButton(onClick = { openFile.launch(arrayOf("*/*")) }) { Text("Choose a file") }
            }
        }
    }
    done?.let { SettingsGroup { Hint(it) } }
    when (val k = content) {
        null -> Unit
        ImportContent.Unknown -> if (text.isNotBlank()) SettingsGroup { Hint("This isn't something ResProxy can import.") }
        is ImportContent.Backup -> SettingsGroup("Backup") {
            Column(Modifier.padding(16.dp)) { BackupSection(importOnly = true, initialText = k.text) }
        }
        is ImportContent.WireGuard -> WireGuardImport(k) { p ->
            scope.launch { c.vpn.upsert(p); done = "VPN profile “${p.name}” saved (Settings → VPN)"; content = null; text = "" }
        }
        is ImportContent.Proxies -> ProxiesImport(s, k) { p, t ->
            scope.launch {
                val acc = c.accounts.get(p) ?: dev.resproxy.data.Account(provider = p)
                val added = Providers.parseProxyList(k.text, p, t)
                val known = acc.proxies.map { it.host to it.port() }.toSet()
                val fresh = added.filter { (it.host to it.port()) !in known }
                c.accounts.save(acc.copy(proxies = acc.proxies + fresh))
                done = "${fresh.size} proxies added to ${p.label} (${added.size - fresh.size} already there)"
                content = null; text = ""
            }
        }
        is ImportContent.Chain -> ChainImport(s, k.share) { use ->
            scope.launch {
                val (next, id, profiles) = c.settings.current().importChain(k.share, c.vpn.profiles())
                // The profile first: a chain pointing at a profile that isn't saved yet would be a broken hop.
                if (profiles.size != c.vpn.profiles().size) c.vpn.saveProfiles(profiles)
                c.settings.update { cur -> cur.copy(chains = next.chains, activeChain = if (use) id else cur.activeChain) }
                done = "Chain “${next.chains.first { it.id == id }.name}” added" + if (use) " and in use" else ""
                content = null; text = ""
            }
        }
    }
}

private fun dev.resproxy.data.StaticProxy.port() = if (socksPort > 0) socksPort else httpPort

@Composable
private fun WireGuardImport(k: ImportContent.WireGuard, onSave: (VpnProfile) -> Unit) {
    var name by remember(k.config) { mutableStateOf(k.name) }
    SettingsGroup("WireGuard config") {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedTextField(name, { name = it }, singleLine = true, label = { Text("Name") }, modifier = Modifier.fillMaxWidth())
            FilledTonalButton(enabled = name.isNotBlank(), onClick = { onSave(VpnProfile(name = name.trim(), config = k.config)) }) {
                Text("Save VPN profile")
            }
        }
    }
}

@Composable
private fun ProxiesImport(s: AppSettings, k: ImportContent.Proxies, onAdd: (Provider, ProxyType) -> Unit) {
    var provider by remember { mutableStateOf(s.provider.takeIf { p -> p.types.any { it != ProxyType.RESIDENTIAL } } ?: Provider.IPROYAL) }
    var type by remember { mutableStateOf(ProxyType.ISP) }
    val providers = Provider.shown.filter { p -> p.types.any { it != ProxyType.RESIDENTIAL } }
    val types = provider.types.filter { it != ProxyType.RESIDENTIAL }
    if (type !in types) type = types.first()
    SettingsGroup("${k.count} proxies") {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Add them to", style = MaterialTheme.typography.labelMedium)
            Choice(providers, provider, label = { it.label }) { provider = it }
            if (types.size > 1) Choice(types, type, label = { it.label }) { type = it }
            FilledTonalButton(onClick = { onAdd(provider, type) }) { Text("Add ${k.count} proxies") }
        }
    }
}

@Composable
private fun ChainImport(s: AppSettings, share: ChainShare, onAdd: (use: Boolean) -> Unit) {
    val c = LocalContext.current.container
    val profiles by c.vpn.profiles.collectAsState(initial = emptyList())
    val mullvad by c.vpn.mullvad.collectAsState(initial = null)
    val accounts by c.accounts.accounts.collectAsState(initial = emptyMap())
    val joined by c.tailnet.joined.collectAsState()
    val ch = share.chain
    SettingsGroup("Chain “${ch.name.ifEmpty { "Shared chain" }}”") {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text("Phone", style = MaterialTheme.typography.bodySmall)
            ch.hops.forEach { h ->
                val (label, missing) = when (h.hopKind) {
                    HopKind.EXIT -> "Exit node: ${h.exitNodeName.ifEmpty { h.exitNode }}" to (joined == null)
                    HopKind.VPN -> when (val e = VpnExit.parse(h.vpn)) {
                        is VpnExit.Mullvad -> "VPN: Mullvad ${e.code}" to (mullvad == null)
                        is VpnExit.Imported -> "VPN: " + (share.vpnProfile?.name ?: "a profile that wasn't included") to
                            (share.vpnProfile == null && profiles.none { it.id == e.id })
                        null -> "VPN" to true
                    }
                    HopKind.PROXY -> "Proxy: ${productLabel(h.provider, h.proxyType)}" + (if (h.proxyType == ProxyType.RESIDENTIAL) " · ${h.location.label}" else "") to
                        (accounts[h.provider]?.ready(h.proxyType) != true)
                    null -> "Unknown hop" to true
                }
                Text("↓ $label" + if (missing) " — not set up here" else "",
                    color = if (missing) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurface)
            }
            Text("↓ Internet", style = MaterialTheme.typography.bodySmall)
            Text("DNS: " + if (ch.dns.mode == "CUSTOM") ch.dns.servers.joinToString(", ") else s.dnsLabel(ch.dns), style = MaterialTheme.typography.bodySmall)
            Text("If the IP fails: " + if (ch.warnOnly) "warn only" else "block traffic", style = MaterialTheme.typography.bodySmall)
            if (ch.usesTailnet) Text("Tailnet: on", style = MaterialTheme.typography.bodySmall)
            // The profile is used only by a hop naming an imported profile (a Mullvad hop stays Mullvad).
            share.vpnProfile?.takeIf { ch.hop(HopKind.VPN)?.let { h -> VpnExit.parse(h.vpn) } is VpnExit.Imported }?.let { p ->
                val endpoint = p.config.lines().map { it.trim() }.firstOrNull { it.lowercase().startsWith("endpoint") }
                    ?.substringAfter('=', "")?.trim().orEmpty()
                Text("Includes the VPN profile “${p.name}” (with its private key)" + (if (endpoint.isNotEmpty()) ", server $endpoint." else "."),
                    style = MaterialTheme.typography.bodySmall)
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                FilledTonalButton(onClick = { onAdd(true) }) { Text("Add and use") }
                OutlinedButton(onClick = { onAdd(false) }) { Text("Add") }
            }
        }
    }
}

/** The chain as a link and a QR code; the VPN profile (its private key) only when ticked. */
@Composable
fun ShareChainDialog(s: AppSettings, chain: Chain, onDismiss: () -> Unit) {
    val ctx = LocalContext.current
    val c = ctx.container
    val profiles by c.vpn.profiles.collectAsState(initial = emptyList())
    val profile = (chain.hop(HopKind.VPN)?.let { VpnExit.parse(it.vpn) } as? VpnExit.Imported)?.let { e -> profiles.firstOrNull { it.id == e.id } }
    var withProfile by remember { mutableStateOf(false) }
    val link = s.shareChain(chain, if (withProfile) profile else null).link
    val qr = remember(link) { runCatching { qrBitmap(link, 720) }.getOrNull() }
    val tailnet by c.tailnet.ui.collectAsState()
    val peers = tailnet.status?.takeIf { it.running }?.peers.orEmpty().sortedWith(compareBy({ !it.online }, { it.shortName }))
    val scope = rememberCoroutineScope()
    var sendResult by remember { mutableStateOf<String?>(null) }
    var sending by remember { mutableStateOf<String?>(null) }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Share “${chain.name}”") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp),
                horizontalAlignment = Alignment.CenterHorizontally) {
                qr?.let { Image(it.asImageBitmap(), "QR code", Modifier.size(260.dp)) }
                Text("Scan it with the other phone's camera, or send the link. Accounts and passwords never go along; " +
                    "Mullvad hops carry the place only.", style = MaterialTheme.typography.bodySmall)
                if (profile != null) Row(verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(withProfile, { withProfile = it })
                    Text("Include the VPN profile “${profile.name}” (its private key: only to your own devices)", style = MaterialTheme.typography.bodySmall)
                }
                if (peers.isNotEmpty()) {
                    Text("Send to your device over the tailnet", style = MaterialTheme.typography.labelMedium, modifier = Modifier.fillMaxWidth().padding(top = 8.dp))
                    Text("It opens there for a look before saving. Only ResProxy for Android receives: for other devices use the link or QR code.",
                        style = MaterialTheme.typography.bodySmall)
                    peers.forEach { p ->
                        // Only ResProxy for Android listens for chains (iOS can't, computers have only the extension).
                        val cantReceive = !p.os.equals("android", ignoreCase = true)
                        val target = p.ips.firstOrNull() ?: p.shortName
                        PickRow(p.shortName, when {
                            sending == p.shortName -> "Sending…"
                            cantReceive -> "${p.os.ifEmpty { "This device" }}: can't receive"
                            !p.online -> "Offline: may not answer"
                            else -> p.os.ifEmpty { null }
                        }, selected = false) {
                            if (cantReceive || sending != null) return@PickRow
                            sending = p.shortName
                            scope.launch {
                                val err = withContext(Dispatchers.IO) { dev.resproxy.net.Tailnet.sendShare(target, link) }
                                sendResult = err?.let { "Not sent to ${p.shortName}: $it" } ?: "Sent to ${p.shortName}. Open the notification there to save it."
                                sending = null
                            }
                        }
                    }
                    sendResult?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.primary) }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = {
                ctx.startActivity(Intent.createChooser(Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, link), "Share chain"))
            }) { Text("Share link") }
        },
        dismissButton = {
            TextButton(onClick = {
                ctx.getSystemService(ClipboardManager::class.java).setPrimaryClip(ClipData.newPlainText("ResProxy chain", link))
            }) { Text("Copy") }
        },
    )
}

internal fun qrBitmap(text: String, size: Int): Bitmap {
    val m = QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, size, size, mapOf(EncodeHintType.ERROR_CORRECTION to ErrorCorrectionLevel.L, EncodeHintType.MARGIN to 2))
    val px = IntArray(m.width * m.height) { i -> if (m.get(i % m.width, i / m.width)) 0xff000000.toInt() else 0xffffffff.toInt() }
    return Bitmap.createBitmap(px, m.width, m.height, Bitmap.Config.ARGB_8888)
}
