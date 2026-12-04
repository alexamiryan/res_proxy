package dev.resproxy.ui

import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import dev.resproxy.container
import dev.resproxy.data.Account
import dev.resproxy.data.Provider
import dev.resproxy.data.ProxyType
import dev.resproxy.data.StaticProxy
import dev.resproxy.provider.Providers
import kotlinx.coroutines.launch

/**
 * One provider: residential login, ISP and mobile proxy lists (as the provider sells them), API access and what's
 * left on the account. Proxy list edits are saved right away; the login and tokens with Save.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AccountScreen(provider: Provider, canGoBack: Boolean, onDone: () -> Unit) {
    val ctx = LocalContext.current
    val c = ctx.container
    val scope = rememberCoroutineScope()
    val accounts by c.accounts.accounts.collectAsState(initial = null)
    val balances by c.balances.balances.collectAsState(initial = emptyMap())
    val saved = accounts?.get(provider)
    var loaded by remember { mutableStateOf(false) }
    var username by remember { mutableStateOf("") }
    var password by remember { mutableStateOf("") }
    var token by remember { mutableStateOf("") }
    var token2 by remember { mutableStateOf("") }
    var apiLogin by remember { mutableStateOf("") }
    var apiPassword by remember { mutableStateOf("") }
    var showPassword by remember { mutableStateOf(false) }
    var refreshing by remember { mutableStateOf(false) }
    var removing by remember { mutableStateOf(false) }

    LaunchedEffect(provider, accounts != null) {
        if (accounts == null || loaded) return@LaunchedEffect
        saved?.let {
            username = it.username; password = it.password; token = it.apiToken; token2 = it.apiToken2
            apiLogin = it.apiLogin; apiPassword = it.apiPassword
        }
        loaded = true
    }

    /** The form's fields on top of the stored account (whose proxy list may have changed meanwhile). */
    suspend fun store(): Account {
        val base = c.accounts.get(provider) ?: Account(provider)
        val acc = base.copy(
            username = username, password = password, apiToken = token, apiToken2 = token2,
            apiLogin = apiLogin, apiPassword = apiPassword,
        )
        c.accounts.save(acc)
        return acc
    }

    suspend fun saveProxies(f: (List<StaticProxy>) -> List<StaticProxy>) {
        val base = c.accounts.get(provider) ?: store()
        val acc = base.copy(proxies = f(base.proxies))
        c.accounts.save(acc)
        // Only ISP set up (say): select it, so Home isn't left on a product that can't connect.
        c.settings.update { s ->
            if (s.provider != provider || acc.ready(s.proxyType)) s
            else provider.types.firstOrNull { acc.ready(it) }?.let { s.copy(proxyType = it) } ?: s
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(provider.label) },
                navigationIcon = {
                    if (canGoBack) IconButton(onClick = onDone) { Icon(Icons.AutoMirrored.Filled.ArrowBack, "Back") }
                },
                actions = { if (saved != null) TextButton(onClick = { removing = true }) { Text("Remove") } },
            )
        },
    ) { pad ->
        if (!loaded) return@Scaffold
        Column(
            Modifier.fillMaxSize().padding(pad).verticalScroll(rememberScrollState()).padding(horizontal = 16.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(20.dp),
        ) {
            Hint(providerIntro(provider), Modifier.padding(horizontal = 4.dp))

            if (ProxyType.RESIDENTIAL in provider.types) SettingsGroup("Residential") {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        when (provider) {
                            Provider.IPROYAL -> "Proxy username and password from the dashboard (Residential → Proxy access), not your website login."
                            else -> "Proxy username and password from the dashboard (Proxies → Residential), usually like geonode_abc123."
                        } + " You can paste the whole proxy line (host:port:username:password).",
                        style = MaterialTheme.typography.bodySmall,
                    )
                    OutlinedTextField(
                        username,
                        { v ->
                            val parsed = parseProxyLine(v)
                            if (parsed != null) { username = parsed.first; password = parsed.second } else username = v.trim()
                        },
                        label = { Text("Proxy username") }, singleLine = true, modifier = Modifier.fillMaxWidth(),
                        isError = username.contains('@'),
                        supportingText = if (username.contains('@')) {
                            { Text("This looks like your website login email. The proxy username is a different, generated value.") }
                        } else null,
                    )
                    OutlinedTextField(
                        password, { password = it.trim() }, label = { Text("Proxy password") }, singleLine = true,
                        visualTransformation = if (showPassword) VisualTransformation.None else PasswordVisualTransformation(),
                        trailingIcon = {
                            IconButton(onClick = { showPassword = !showPassword }) {
                                Icon(if (showPassword) Icons.Default.VisibilityOff else Icons.Default.Visibility, "Show password")
                            }
                        },
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            }

            for (type in provider.types.filter { it != ProxyType.RESIDENTIAL }) {
                StaticProxiesGroup(provider, type, saved?.proxies(type).orEmpty(), balances[provider], ::saveProxies)
            }

            SettingsGroup("API access") {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    when (provider) {
                        Provider.IPROYAL -> {
                            Hint("Both tokens are in the IPRoyal dashboard → Settings → API. Optional.", Modifier)
                            SecretField("Residential API token", token, "Traffic left and the list of available cities") { token = it }
                            SecretField("Main API token", token2, "Expiry dates of your ISP and mobile proxies") { token2 = it }
                        }
                        Provider.GEONODE -> {
                            Hint("Your dashboard login (app.geonode.com) for the list of states and cities and the traffic used. " +
                                "Without it the proxy login is tried.", Modifier)
                            OutlinedTextField(apiLogin, { apiLogin = it.trim() }, label = { Text("Dashboard login (email)") },
                                singleLine = true, modifier = Modifier.fillMaxWidth())
                            SecretField("Dashboard password", apiPassword, null) { apiPassword = it }
                        }
                        Provider.MOBILEPROXY -> {
                            Hint("API token from mobileproxy.space → Personal account → API. With it the app lists your proxies, " +
                                "their change-IP links and expiry, and the account balance.", Modifier)
                            SecretField("API token", token, null) { token = it }
                        }
                        Provider.GENERIC -> Hint("No API.", Modifier)
                    }
                }
            }

            if (provider != Provider.GENERIC) SettingsGroup("Balance") {
                val b = balances[provider]
                val lines = balanceLines(provider, saved, b)
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    if (lines.isEmpty()) Hint("Add API access above to see what's left on the account.", Modifier)
                    lines.forEach { Text(it, style = MaterialTheme.typography.bodyMedium) }
                    b?.error?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error) }
                    b?.fetchedAt?.takeIf { it > 0 }?.let { Hint("Updated ${ago(it)}", Modifier) }
                    Spacer(Modifier.height(4.dp))
                    FilledTonalButton(
                        onClick = {
                            refreshing = true
                            scope.launch {
                                try {
                                    store()
                                    c.refreshBalances(force = true, only = provider)
                                } finally {
                                    refreshing = false
                                }
                            }
                        },
                        enabled = !refreshing,
                    ) { Text(if (refreshing) "Checking…" else if (provider == Provider.MOBILEPROXY) "Save and load proxies" else "Save and check now") }
                }
            }

            Button(
                onClick = {
                    scope.launch {
                        val acc = store()
                        c.appScope.launch { c.locations(provider).refresh(acc, force = true) }
                        c.appScope.launch { runCatching { c.refreshBalances(force = true, only = provider) } }
                        onDone()
                    }
                },
                enabled = username.isBlank() == password.isBlank(),
                modifier = Modifier.fillMaxWidth(),
            ) { Text("Save") }
            Text("Stored encrypted on this device only.", style = MaterialTheme.typography.labelSmall)
            Spacer(Modifier.height(16.dp))
        }
    }

    if (removing) AlertDialog(
        onDismissRequest = { removing = false },
        title = { Text("Remove ${provider.label}?") },
        text = { Text("Its login, proxies and API tokens are deleted from this device.") },
        confirmButton = {
            TextButton(onClick = {
                removing = false
                scope.launch { c.accounts.remove(provider); c.balances.remove(provider); onDone() }
            }) { Text("Remove") }
        },
        dismissButton = { TextButton(onClick = { removing = false }) { Text("Cancel") } },
    )
}

private const val MAX_FILE_BYTES = 1 shl 20

private fun providerIntro(p: Provider) = when (p) {
    Provider.IPROYAL -> "IPRoyal sells rotating residential traffic, static ISP IPs and dedicated mobile proxies. Set up the ones you bought."
    Provider.GEONODE -> "Geonode: rotating residential traffic and static ISP IPs."
    Provider.MOBILEPROXY -> "mobileproxy.space: dedicated mobile proxies. Add your API token to load them, or paste them below."
    Provider.GENERIC -> "Any SOCKS5 or HTTP proxy."
}

@Composable
private fun SecretField(label: String, value: String, hint: String?, onChange: (String) -> Unit) {
    OutlinedTextField(
        value, { onChange(it.trim()) }, label = { Text(label) }, singleLine = true,
        visualTransformation = PasswordVisualTransformation(), modifier = Modifier.fillMaxWidth(),
        supportingText = hint?.let { { Text(it) } },
    )
}

/** An ISP or mobile proxy list: paste many, add or edit one, delete. */
@Composable
private fun StaticProxiesGroup(
    provider: Provider,
    type: ProxyType,
    list: List<StaticProxy>,
    balance: dev.resproxy.provider.Balance?,
    save: suspend ((List<StaticProxy>) -> List<StaticProxy>) -> Unit,
) {
    val scope = rememberCoroutineScope()
    val ctx = LocalContext.current
    var pasting by remember { mutableStateOf(false) }
    var editing by remember { mutableStateOf<StaticProxy?>(null) }

    /** Adds [added], skipping ones already in the list (same host, ports and username). */
    fun addAll(added: List<StaticProxy>) {
        scope.launch {
            save { all ->
                val key = { p: StaticProxy -> listOf(p.host, p.httpPort, p.socksPort, p.username) }
                val have = all.map(key).toSet()
                all + added.filter { key(it) !in have }
            }
        }
    }

    // A text or CSV file with one proxy per line (an order exported from the dashboard).
    val openFile = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            val text = runCatching {
                withContext(Dispatchers.IO) {
                    ctx.contentResolver.openInputStream(uri)?.use { input ->
                        val bytes = input.readBytes()
                        if (bytes.size > MAX_FILE_BYTES) throw java.io.IOException("the file is larger than 1 MB")
                        bytes.decodeToString()
                    }.orEmpty()
                }
            }.getOrElse { e ->
                Toast.makeText(ctx, "Couldn't read the file: ${e.message}", Toast.LENGTH_LONG).show()
                return@launch
            }
            val found = Providers.parseProxyList(text, provider, type)
            if (found.isEmpty()) {
                Toast.makeText(ctx, "No proxies found in the file (one per line: host:port:username:password, or CSV)", Toast.LENGTH_LONG).show()
            } else {
                addAll(found)
                Toast.makeText(ctx, "Loaded ${found.size} ${type.label} prox${if (found.size == 1) "y" else "ies"}", Toast.LENGTH_SHORT).show()
            }
        }
    }
    SettingsGroup("${type.label} proxies") {
        if (list.isEmpty()) Hint(
            if (type == ProxyType.ISP) "Static IPs: each line from your order is one proxy (host:port:username:password)."
            else "Dedicated mobile proxies; add the change-IP link to get a new IP from the app.",
        )
        list.forEachIndexed { i, p ->
            if (i > 0) GroupDivider()
            SettingRow(
                p.label,
                staticSubtitle(p, balance),
                onClick = { editing = p },
                trailing = {
                    IconButton(onClick = { scope.launch { save { all -> all.filterNot { it.id == p.id } } } }) {
                        Icon(Icons.Default.Delete, "Delete")
                    }
                },
            )
        }
        GroupDivider()
        Row(Modifier.padding(horizontal = 8.dp)) {
            TextButton(onClick = { pasting = true }) { Text("Paste") }
            TextButton(onClick = { openFile.launch(arrayOf("text/*", "application/csv", "application/vnd.ms-excel", "application/octet-stream")) }) {
                Text("Load from file")
            }
            TextButton(onClick = { editing = StaticProxy(type = type) }) { Text("Add one") }
        }
    }
    if (pasting) PasteDialog(provider, type, onDismiss = { pasting = false }) { added ->
        pasting = false
        addAll(added)
    }
    editing?.let { e ->
        ProxyEditor(e, onDismiss = { editing = null }) { done ->
            editing = null
            scope.launch { save { all -> if (all.any { it.id == done.id }) all.map { if (it.id == done.id) done else it } else all + done } }
        }
    }
}

internal fun staticSubtitle(p: StaticProxy, b: dev.resproxy.provider.Balance?): String {
    val ports = listOfNotNull(
        p.httpPort.takeIf { it > 0 }?.let { "HTTP $it" }, p.socksPort.takeIf { it > 0 }?.let { "SOCKS5 $it" },
    ).joinToString(" · ")
    val exp = Providers.expiryOf(p, b).takeIf { it > 0 }?.let { expiryText(it) }
    return listOfNotNull(
        p.host.takeIf { p.name.isNotBlank() }, ports.ifEmpty { null }, p.country.ifBlank { null }, exp,
        "change-IP link".takeIf { p.rotateUrl.isNotBlank() },
    ).joinToString(" · ")
}

internal fun expiryText(at: Long): String {
    val left = at - System.currentTimeMillis()
    return if (left <= 0) "expired" else "expires in ${Providers.formatLeft(left)}"
}

internal fun ago(t: Long): String {
    val m = (System.currentTimeMillis() - t) / 60_000
    return when {
        m < 1 -> "just now"
        m < 60 -> "$m min ago"
        m < 48 * 60 -> "${m / 60} h ago"
        else -> "${m / 1440} days ago"
    }
}

/** What the provider says is left, one line per figure. */
internal fun balanceLines(provider: Provider, a: Account?, b: dev.resproxy.provider.Balance?): List<String> {
    if (b == null) return emptyList()
    return listOfNotNull(
        b.trafficLeftBytes?.let { "Residential traffic left: ${Providers.formatBytes(it)}" },
        b.trafficUsedBytes?.let { "Traffic used: ${Providers.formatBytes(it)}" },
        b.money?.let { "Account balance: ${String.format(java.util.Locale.US, "%.2f", it)} ${b.currency}".trim() },
        b.ispExpiry?.let { "ISP plan ${expiryText(it)}" },
        b.mobileExpiry?.let { "Mobile plan ${expiryText(it)}" },
        a?.proxies?.mapNotNull { p -> p.expiresAt.takeIf { it > 0 } }?.minOrNull()
            ?.takeIf { provider == Provider.MOBILEPROXY }?.let { "Next proxy ${expiryText(it)}" },
    )
}

@Composable
private fun PasteDialog(provider: Provider, type: ProxyType, onDismiss: () -> Unit, onAdd: (List<StaticProxy>) -> Unit) {
    var text by remember { mutableStateOf("") }
    val parsed = remember(text) { Providers.parseProxyList(text, provider, type) }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Paste ${type.label} proxies") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    "One per line: host:port:username:password (or username:password@host:port)." +
                        if (type == ProxyType.MOBILE) " Put the change-IP link after the proxy on the same line." else "",
                    style = MaterialTheme.typography.bodySmall,
                )
                OutlinedTextField(text, { text = it }, modifier = Modifier.fillMaxWidth().heightIn(min = 140.dp), label = { Text("Proxies") })
                Text("${parsed.size} found", style = MaterialTheme.typography.labelMedium)
            }
        },
        confirmButton = { TextButton(onClick = { onAdd(parsed) }, enabled = parsed.isNotEmpty()) { Text("Add ${parsed.size}") } },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } },
    )
}

@Composable
private fun ProxyEditor(start: StaticProxy, onDismiss: () -> Unit, onSave: (StaticProxy) -> Unit) {
    var p by remember { mutableStateOf(start) }
    var http by remember { mutableStateOf(start.httpPort.takeIf { it > 0 }?.toString().orEmpty()) }
    var socks by remember { mutableStateOf(start.socksPort.takeIf { it > 0 }?.toString().orEmpty()) }
    val ok = p.host.isNotBlank() && (http.toIntOrNull() ?: 0) + (socks.toIntOrNull() ?: 0) > 0
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(if (start.host.isEmpty()) "Add ${start.type.label} proxy" else "Edit proxy") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                OutlinedTextField(p.name, { p = p.copy(name = it) }, label = { Text("Name (optional)") }, singleLine = true)
                OutlinedTextField(p.host, { p = p.copy(host = it.trim()) }, label = { Text("Host or IP") }, singleLine = true)
                OutlinedTextField(http, { http = it.filter(Char::isDigit).take(5) }, label = { Text("HTTP port") }, singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number))
                OutlinedTextField(socks, { socks = it.filter(Char::isDigit).take(5) }, label = { Text("SOCKS5 port") }, singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number))
                OutlinedTextField(p.username, { p = p.copy(username = it.trim()) }, label = { Text("Username") }, singleLine = true)
                OutlinedTextField(p.password, { p = p.copy(password = it.trim()) }, label = { Text("Password") }, singleLine = true,
                    visualTransformation = PasswordVisualTransformation())
                OutlinedTextField(p.country, { p = p.copy(country = it) }, label = { Text("Country / city (optional)") }, singleLine = true)
                if (p.type == ProxyType.MOBILE) {
                    OutlinedTextField(p.rotateUrl, { p = p.copy(rotateUrl = it.trim()) }, label = { Text("Change-IP link") }, singleLine = true)
                }
            }
        },
        confirmButton = {
            TextButton(
                onClick = { onSave(p.copy(httpPort = http.toIntOrNull() ?: 0, socksPort = socks.toIntOrNull() ?: 0)) },
                enabled = ok,
            ) { Text("Save") }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } },
    )
}

/** `host:port:user:pass` or `user:pass@host:port` (as providers show them) → (user, pass). */
internal fun parseProxyLine(text: String): Pair<String, String>? {
    val t = text.trim().removePrefix("socks5://").removePrefix("http://")
    Regex("""^[^\s:@]+\.[^\s:@]+:\d+:([^\s:]+):(\S+)$""").find(t)?.let { return it.groupValues[1] to it.groupValues[2] }
    Regex("""^([^\s:@]+):(\S+)@[^\s:@]+:\d+$""").find(t)?.let { return it.groupValues[1] to it.groupValues[2] }
    return null
}
