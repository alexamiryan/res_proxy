package dev.resproxy.ui

// Settings → DNS and the chain's DNS picker (shared/FORMAT.md → Chains, DNS), as iOS's App/DnsViews.swift: saved
// servers (DoH, DoT, plain DNS over TCP), the default DNS, and per chain Default / Automatic / its own servers in order.

import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Dns
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalContext
import dev.resproxy.container
import dev.resproxy.data.AppSettings
import dev.resproxy.data.ChainDns
import dev.resproxy.data.DnsServer
import dev.resproxy.data.dnsLabel
import dev.resproxy.data.removeDnsServer
import dev.resproxy.data.usersOfDnsServer

/** Settings → DNS. */
@Composable
fun DnsSettings(s: AppSettings, update: (f: (AppSettings) -> AppSettings) -> Unit) {
    var adding by remember { mutableStateOf(false) }
    var picking by remember { mutableStateOf(false) }
    var deleting by remember { mutableStateOf<DnsServer?>(null) }
    SettingsGroup("Default DNS") {
        SettingRow("Chains set to Default", s.dnsLabel(s.dns), Icons.Default.Dns, onClick = { picking = true })
        Hint("Automatic: the proxy resolves names, a VPN uses its own DNS, an exit node 1.1.1.1 through it. " +
            "Custom servers are asked through the chain, never from this phone directly.")
    }
    SettingsGroup("Saved servers") {
        s.dnsServers.forEachIndexed { i, d ->
            if (i > 0) GroupDivider()
            SettingRow(d.name.ifEmpty { d.address }, d.address + if (d.kind == null) " · not a valid address" else "",
                Icons.Default.Dns, onClick = { deleting = d })
        }
        if (s.dnsServers.isNotEmpty()) GroupDivider()
        SettingRow("Add a server", "Cloudflare, Quad9, Google, Mullvad or your own", Icons.Default.Add, onClick = { adding = true })
    }
    if (adding) DnsServerDialog(s, onDismiss = { adding = false }) { d ->
        adding = false
        update { it.copy(dnsServers = it.dnsServers + d) }
    }
    if (picking) DnsPickerDialog(s, s.dns, allowDefault = false, onDismiss = { picking = false }) { d ->
        picking = false
        update { it.copy(dns = d) }
    }
    deleting?.let { d ->
        val (chains, global) = s.usersOfDnsServer(d.id)
        val users = chains + listOfNotNull("the default DNS".takeIf { global })
        AlertDialog(
            onDismissRequest = { deleting = null },
            title = { Text("Delete ${d.name.ifEmpty { d.address }}?") },
            text = { Text(if (users.isEmpty()) "No chain uses it." else "Used by: ${users.joinToString(", ")}. They stop using it (Automatic if it was their only server).") },
            confirmButton = { TextButton(onClick = { deleting = null; update { it.removeDnsServer(d.id) } }) { Text("Delete") } },
            dismissButton = { TextButton(onClick = { deleting = null }) { Text("Cancel") } },
        )
    }
}

/** A new saved server: a preset or name + address. */
@Composable
private fun DnsServerDialog(s: AppSettings, onDismiss: () -> Unit, onSave: (DnsServer) -> Unit) {
    var name by remember { mutableStateOf("") }
    var address by remember { mutableStateOf("") }
    val kind = DnsServer.kind(address.trim())
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Add a DNS server") },
        text = {
            LazyColumn {
                item {
                    OutlinedTextField(name, { name = it }, singleLine = true, label = { Text("Name") })
                    OutlinedTextField(address, { address = it }, singleLine = true, label = { Text("Address") },
                        supportingText = {
                            Text(when (kind) {
                                DnsServer.Kind.DOH -> "DNS over HTTPS"
                                DnsServer.Kind.DOT -> "DNS over TLS (certificate checked)"
                                DnsServer.Kind.TCP -> "Plain DNS (over TCP)"
                                null -> "https://… (DoH), tls://host (DoT) or an IP address"
                            })
                        })
                }
                val presets = DnsServer.presets.filter { p -> s.dnsServers.none { it.address == p.address } }
                if (presets.isNotEmpty()) item { GroupLabel("Ready-made") }
                items(presets, key = { it.address }) { p ->
                    PickRow(p.name, p.address, selected = false) { onSave(p.copy(id = dev.resproxy.data.chainId())) }
                }
            }
        },
        confirmButton = {
            TextButton(enabled = kind != null, onClick = {
                onSave(DnsServer(name = name.trim().ifEmpty { address.trim() }, address = address.trim()))
            }) { Text("Save") }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } },
    )
}

/**
 * Default (chains only), Automatic, Tailnet DNS, or saved servers in the order they're ticked. [allowDefault] false: the default DNS
 * itself (Automatic or Custom).
 */
@Composable
fun DnsPickerDialog(s: AppSettings, current: ChainDns, allowDefault: Boolean, onDismiss: () -> Unit, onPick: (ChainDns) -> Unit) {
    val ui by LocalContext.current.container.tailnet.ui.collectAsState()
    val joined by LocalContext.current.container.tailnet.joined.collectAsState()
    val tailnetSub = run {
        val st = ui.status
        when {
            joined == null -> "Set up the tailnet to use it (Settings → Tailnet)"
            st == null || !st.running -> "Your tailnet's nameservers and split DNS"
            st.dnsServers.isEmpty() && st.dnsDomains.isEmpty() -> "No nameservers set in the tailnet: the exit resolves"
            else -> listOfNotNull(st.dnsServers.joinToString(", ").ifEmpty { null },
                st.dnsDomains.joinToString(", ").ifEmpty { null }?.let { "split DNS: $it" }).joinToString(" · ")
        }
    }
    var picked by remember { mutableStateOf(if (current.mode == "CUSTOM") current.servers else emptyList()) }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("DNS") },
        text = {
            LazyColumn {
                if (allowDefault) item {
                    PickRow("Default", s.dnsLabel(s.dns), selected = current.mode == "DEFAULT" && picked.isEmpty()) { onPick(ChainDns("DEFAULT")) }
                }
                item {
                    PickRow("Automatic", "The exit resolves names", selected = current.mode == "AUTO" && picked.isEmpty()) { onPick(ChainDns("AUTO")) }
                }
                item {
                    PickRow("Tailnet DNS", tailnetSub, selected = current.mode == "TAILNET" && picked.isEmpty()) { onPick(ChainDns("TAILNET")) }
                    Hint("Tailnet DNS uses your tailnet's DNS settings (Tailscale admin console → DNS): split DNS domains go to their servers, the rest to its nameservers (the exit resolves when it has none). Servers in the tailnet are asked through it, the rest through the chain.")
                }
                if (s.dnsServers.isNotEmpty()) item { GroupLabel("Saved servers (asked in this order)") }
                items(s.dnsServers, key = { it.id }) { d ->
                    val at = picked.indexOf(d.id)
                    PickRow((if (at >= 0) "${at + 1}. " else "") + d.name.ifEmpty { d.address }, d.address, selected = at >= 0) {
                        picked = if (at >= 0) picked - d.id else picked + d.id
                    }
                }
                if (s.dnsServers.isEmpty()) item { Hint("Add servers in Settings → DNS to pick them here.") }
            }
        },
        confirmButton = {
            TextButton(enabled = picked.isNotEmpty(), onClick = { onPick(ChainDns("CUSTOM", picked)) }) { Text("Use these") }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } },
    )
}
