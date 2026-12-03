package dev.resproxy.ui

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Card
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import dev.resproxy.data.Account
import dev.resproxy.data.AppSettings
import dev.resproxy.data.Provider
import dev.resproxy.data.ProxyType
import dev.resproxy.data.StaticProxy
import dev.resproxy.provider.Balance
import dev.resproxy.provider.Providers

/**
 * Asks twice before changing a kept IP (keepIp): a paid static IP shouldn't change by a stray tap.
 * [what] names the change ("Get a new IP", "Switch to 1.2.3.4").
 */
@Composable
fun ConfirmTwice(what: String, onConfirm: () -> Unit, onDismiss: () -> Unit) {
    var step by remember { mutableStateOf(1) }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(if (step == 1) "Change this IP?" else "Are you sure?") },
        text = {
            Text(
                if (step == 1) "$what? This IP is set to be kept (Settings → Protection → Keep IP)."
                else "Apps will use a different IP from now on. Sites that know the current IP may ask you to sign in again.",
            )
        },
        confirmButton = {
            TextButton(onClick = { if (step == 1) step = 2 else onConfirm() }) { Text(if (step == 1) "Continue" else "Change IP") }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } },
    )
}

fun productLabel(p: Provider, t: ProxyType) = if (p.types.size > 1) "${p.label} · ${t.label}" else p.label

/** Home: which provider and product, the IP for ISP / mobile, and what's left on the account. */
@Composable
fun ProxyCard(
    s: AppSettings,
    accounts: Map<Provider, Account>,
    balances: Map<Provider, Balance>,
    onPickProduct: () -> Unit,
    onPickIp: () -> Unit,
) {
    val a = accounts[s.provider]
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(horizontal = 16.dp, vertical = 4.dp)) {
            PickerRow("Proxy", productLabel(s.provider, s.proxyType), onClick = onPickProduct)
            if (s.proxyType != ProxyType.RESIDENTIAL) {
                val sel = s.selectedProxy(a)
                PickerRow("IP" + if (s.ipLocked) " · kept" else "", sel?.label ?: "Add proxies in Settings → Providers", onClick = onPickIp)
            }
            balanceLine(s, a, balances[s.provider])?.let {
                Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(bottom = 8.dp))
            }
        }
    }
}

/** One line under the proxy picker: traffic left, or the selected proxy's expiry. */
fun balanceLine(s: AppSettings, a: Account?, b: Balance?): String? {
    val sel = if (s.proxyType == ProxyType.RESIDENTIAL) null else s.selectedProxy(a)
    val parts = listOfNotNull(
        if (s.proxyType == ProxyType.RESIDENTIAL) b?.trafficLeftBytes?.let { "${Providers.formatBytes(it)} left" } else null,
        if (s.proxyType == ProxyType.RESIDENTIAL) b?.trafficUsedBytes?.let { "${Providers.formatBytes(it)} used" } else null,
        sel?.let { p -> Providers.expiryOf(p, b).takeIf { it > 0 }?.let { expiryText(it).replaceFirstChar(Char::uppercase) } },
        b?.money?.let { String.format(java.util.Locale.US, "Balance %.2f %s", it, b.currency).trim() },
    )
    return parts.joinToString(" · ").ifEmpty { null }
}

/** Every provider and product, set up or not; picking one that isn't set up opens its settings. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ProductPickerDialog(
    s: AppSettings,
    accounts: Map<Provider, Account>,
    balances: Map<Provider, Balance>,
    onDismiss: () -> Unit,
    onPick: (Provider, ProxyType) -> Unit,
) {
    Dialog(onDismissRequest = onDismiss, properties = DialogProperties(usePlatformDefaultWidth = false)) {
        Scaffold(
            topBar = {
                TopAppBar(
                    title = { Text("Proxy") },
                    navigationIcon = { IconButton(onClick = onDismiss) { Icon(Icons.AutoMirrored.Filled.ArrowBack, "Back") } },
                )
            },
        ) { pad ->
            LazyColumn(Modifier.fillMaxSize().padding(pad)) {
                for (p in Provider.shown) {
                    val a = accounts[p]
                    item(key = p.name) { GroupLabel(p.label) }
                    for (t in p.types) {
                        item(key = "${p.name}/${t.name}") {
                            val sub = when {
                                a?.ready(t) != true -> "Not set up"
                                t == ProxyType.RESIDENTIAL -> balances[p]?.trafficLeftBytes?.let { "${Providers.formatBytes(it)} left" } ?: "Rotating IPs, any location"
                                else -> a.proxies(t).size.let { "$it IP" + if (it == 1) "" else "s" }
                            }
                            PickRow(t.label, sub, selected = s.provider == p && s.proxyType == t) { onPick(p, t) }
                        }
                    }
                }
            }
        }
    }
}

/** The account's ISP or mobile proxies. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun IpPickerDialog(
    s: AppSettings,
    account: Account?,
    balance: Balance?,
    onDismiss: () -> Unit,
    onManage: () -> Unit,
    onPick: (StaticProxy) -> Unit,
) {
    val list = account?.proxies(s.proxyType).orEmpty()
    val sel = s.selectedProxy(account)
    Dialog(onDismissRequest = onDismiss, properties = DialogProperties(usePlatformDefaultWidth = false)) {
        Scaffold(
            topBar = {
                TopAppBar(
                    title = { Text("${s.provider.label} ${s.proxyType.label} IPs") },
                    navigationIcon = { IconButton(onClick = onDismiss) { Icon(Icons.AutoMirrored.Filled.ArrowBack, "Back") } },
                    actions = { TextButton(onClick = onManage) { Text("Manage") } },
                )
            },
        ) { pad ->
            LazyColumn(Modifier.fillMaxSize().padding(pad)) {
                if (list.isEmpty()) item { Hint("No proxies yet. Tap Manage to paste them.", Modifier.padding(16.dp)) }
                for (p in list) item(key = p.id) {
                    PickRow(p.label, staticSubtitle(p, balance).ifEmpty { null }, selected = p.id == sel?.id) { onPick(p) }
                }
            }
        }
    }
}
