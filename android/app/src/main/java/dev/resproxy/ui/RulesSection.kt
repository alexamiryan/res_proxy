package dev.resproxy.ui

// Settings → Site rules (shared/FORMAT.md → Rules), as iOS's App/RulesViews.swift: rules in order (first match wins),
// each sending its sites direct, blocking them or through another saved chain; the rule chains' state while connected.

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.KeyboardArrowDown
import androidx.compose.material.icons.filled.KeyboardArrowUp
import androidx.compose.material.icons.automirrored.filled.Rule
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import dev.resproxy.data.AppSettings
import dev.resproxy.data.Rule
import dev.resproxy.data.chain
import dev.resproxy.data.rulePlan
import dev.resproxy.data.normalizeMatch
import dev.resproxy.vpn.TunnelState

fun AppSettings.ruleTargetLabel(t: String): String = when (t) {
    Rule.DIRECT -> "Direct (this phone's own IP)"
    Rule.BLOCK -> "Blocked"
    else -> chains.firstOrNull { it.id == t }?.let { "Chain “${it.name}”" + if (it.id == chain.id) " (active)" else "" } ?: "Deleted chain (rule skipped)"
}

@Composable
fun RulesSettings(s: AppSettings, update: (f: (AppSettings) -> AppSettings) -> Unit) {
    val status by TunnelState.status.collectAsState()
    var editing by remember { mutableStateOf<Rule?>(null) }
    val refused = s.rulePlan().refused
    SettingsGroup {
        Hint("Sites matching a rule skip the active chain: they go direct, are blocked, or go through another saved chain. " +
            "The first matching rule wins. Domains include their subdomains; IPs and CIDRs match only connections to that address.")
    }
    SettingsGroup("Rules") {
        s.rules.forEachIndexed { i, r ->
            if (i > 0) GroupDivider()
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    SettingRow(
                        r.name.ifEmpty { r.match.firstOrNull() ?: "Empty rule" },
                        (r.match.take(3).joinToString(", ") + if (r.match.size > 3) " +${r.match.size - 3}" else "") + " → " + s.ruleTargetLabel(r.target) +
                            (refused[r.target]?.let { "\n$it" } ?: ""),
                        Icons.AutoMirrored.Filled.Rule, onClick = { editing = r },
                    )
                }
                Switch(r.enabled, { v -> update { it.copy(rules = it.rules.map { x -> if (x.id == r.id) x.copy(enabled = v) else x }) } },
                    modifier = Modifier.padding(end = 16.dp))
            }
        }
        if (s.rules.isNotEmpty()) GroupDivider()
        SettingRow("Add a rule", "Sites, then where they go", Icons.Default.Add, onClick = { editing = Rule(target = Rule.DIRECT) })
    }
    status.ruleChains?.takeIf { status.isActive }?.let { list ->
        SettingsGroup("Rule chains now") {
            list.forEachIndexed { i, c ->
                if (i > 0) GroupDivider()
                SettingRow(c.name, listOfNotNull(c.exitIp, if (c.open) "traffic allowed" else "blocked", c.message).joinToString(" · "),
                    Icons.AutoMirrored.Filled.Rule, onClick = {})
            }
        }
    }
    editing?.let { r ->
        RuleEditor(s, r, onDismiss = { editing = null }, onDelete = {
            editing = null
            update { it.copy(rules = it.rules.filter { x -> x.id != r.id }) }
        }, onMove = { d ->
            update {
                val l = it.rules.toMutableList()
                val i = l.indexOfFirst { x -> x.id == r.id }
                val j = i + d
                if (i >= 0 && j in l.indices) { val t = l[i]; l[i] = l[j]; l[j] = t }
                it.copy(rules = l)
            }
        }) { saved ->
            editing = null
            update { st ->
                if (st.rules.any { it.id == saved.id }) st.copy(rules = st.rules.map { if (it.id == saved.id) saved else it })
                else st.copy(rules = st.rules + saved)
            }
        }
    }
}

@Composable
private fun RuleEditor(s: AppSettings, r: Rule, onDismiss: () -> Unit, onDelete: () -> Unit, onMove: (Int) -> Unit, onSave: (Rule) -> Unit) {
    var name by remember(r.id) { mutableStateOf(r.name) }
    var sites by remember(r.id) { mutableStateOf(r.match.joinToString("\n")) }
    var target by remember(r.id) { mutableStateOf(r.target) }
    val exists = s.rules.any { it.id == r.id }
    val targets = listOf(Rule.DIRECT, Rule.BLOCK) + s.chains.map { it.id }
    val typed = sites.split('\n', ',', ' ').map { it.trim() }.filter { it.isNotEmpty() }
    val list = typed.mapNotNull(::normalizeMatch).distinct()
    val dropped = typed.filter { normalizeMatch(it) == null }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(if (exists) "Edit rule" else "New rule") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(name, { name = it }, singleLine = true, label = { Text("Name (optional)") }, modifier = Modifier.fillMaxWidth())
                OutlinedTextField(sites, { sites = it }, label = { Text("Sites, one per line") }, minLines = 3,
                    supportingText = {
                        Text(
                            if (dropped.isEmpty()) "example.com, 203.0.113.5 or 10.0.0.0/8"
                            else "Not a site, IP or CIDR, won't be saved: " + dropped.take(3).joinToString(", "),
                            color = if (dropped.isEmpty()) androidx.compose.ui.graphics.Color.Unspecified else MaterialTheme.colorScheme.error,
                        )
                    }, modifier = Modifier.fillMaxWidth().heightIn(min = 120.dp))
                Text("Send them", style = MaterialTheme.typography.labelMedium)
                targets.forEach { t ->
                    PickRow(s.ruleTargetLabel(t), null, selected = t == target) { target = t }
                }
                if (exists) Row {
                    IconButton(onClick = { onMove(-1) }) { Icon(Icons.Default.KeyboardArrowUp, "Earlier") }
                    IconButton(onClick = { onMove(1) }) { Icon(Icons.Default.KeyboardArrowDown, "Later") }
                    TextButton(onClick = onDelete) { Text("Delete rule", color = MaterialTheme.colorScheme.error) }
                }
            }
        },
        confirmButton = {
            TextButton(enabled = list.isNotEmpty(), onClick = { onSave(r.copy(name = name.trim(), match = list, target = target)) }) { Text("Save") }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } },
    )
}
