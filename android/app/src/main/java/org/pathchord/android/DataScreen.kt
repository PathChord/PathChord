package org.pathchord.android

import android.text.format.Formatter
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import org.pathchord.android.IngressVpnService.Status

@Composable
private fun amount(bytes: Long) = Formatter.formatShortFileSize(LocalContext.current, bytes)

@Composable
private fun Caption(text: String) {
    Text(text, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
}

@Composable
private fun Setting(label: Int, checked: Boolean, tag: String, enabled: Boolean, change: (Boolean) -> Unit) {
    Row(
        Modifier.fillMaxWidth().heightIn(min = 48.dp).testTag(tag)
            .toggleable(checked, enabled = enabled, role = Role.Switch, onValueChange = change),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(stringResource(label), Modifier.weight(1f).padding(end = 12.dp),
            style = MaterialTheme.typography.bodyMedium)
        Switch(checked, onCheckedChange = null, enabled = enabled)
    }
}

@Composable
private fun networkState(value: String): String {
    val label = when (value) {
        "accounting_unavailable" -> R.string.accounting_unavailable
        "limit_reached" -> R.string.data_exhausted
        "secondary_unavailable" -> R.string.data_secondary_unavailable
        "offline" -> R.string.offline
        "unsupported" -> R.string.data_unsupported
        "copy_restriction" -> R.string.data_copy_restriction
        "no_capacity" -> R.string.data_no_capacity
        "recovering" -> R.string.data_recovering
        "active" -> R.string.data_active
        "cellular_fallback" -> R.string.data_fallback
        "aggregating" -> R.string.data_aggregating
        "standby" -> R.string.data_standby
        "promoting" -> R.string.data_promoting
        "waiting_for_wifi" -> R.string.data_waiting_wifi
        "unavailable" -> R.string.mode_unavailable
        else -> return value.replace('_', ' ')
    }
    return stringResource(label)
}

@Composable
private fun MeteredSummary(settings: NetworkSettings, usage: Usage?, busy: Boolean, onReset: () -> Unit) {
    val colors = MaterialTheme.colorScheme
    val used = usage?.used ?: settings.used
    // Unsaved edits must not change the displayed allowance.
    val limit = settings.policy.limit
    val remaining = usage?.remaining ?: limit?.let { (it - used).coerceAtLeast(0) }
    var expanded by rememberSaveable { mutableStateOf(false) }
    Panel {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Symbol(Glyph.Data)
            Text(stringResource(R.string.metered_usage), Modifier.weight(1f).padding(horizontal = 10.dp),
                style = MaterialTheme.typography.titleSmall)
            TextButton(onClick = onReset, modifier = Modifier.testTag("reset-metered"), enabled = !busy) {
                Text(stringResource(R.string.data_reset))
            }
        }
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            val formatted = amount(used)
            val description = stringResource(R.string.usage_total, formatted)
            Text(formatted, Modifier.weight(1f).semantics { contentDescription = description },
                style = MaterialTheme.typography.headlineMedium,
                fontWeight = FontWeight.Bold)
            if (remaining == null) {
                Surface(color = colors.primaryContainer, shape = CircleShape) {
                    Text(stringResource(R.string.no_limit), Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
                        style = MaterialTheme.typography.labelMedium)
                }
            } else {
                Box(Modifier.weight(1f), contentAlignment = Alignment.CenterEnd) {
                    Caption(stringResource(R.string.remaining, amount(remaining)))
                }
            }
        }
        if (limit != null) {
            LinearProgressIndicator(
                progress = { (used.toDouble() / limit).coerceIn(0.0, 1.0).toFloat() },
                modifier = Modifier.fillMaxWidth().height(8.dp),
                color = if (used >= limit) colors.error else colors.primary,
            )
            Caption(stringResource(R.string.data_limit, amount(limit)))
        }
        if (usage?.blocked == true) {
            Text(stringResource(R.string.metered_blocked), color = colors.error)
        }
        TextButton(
            onClick = { expanded = !expanded },
            contentPadding = PaddingValues(horizontal = 2.dp),
        ) {
            Symbol(Glyph.Info, Modifier.size(18.dp))
            Spacer(Modifier.width(8.dp))
            Text(stringResource(if (expanded) R.string.data_hide_billing else R.string.data_show_billing))
        }
        if (expanded) Caption(stringResource(R.string.billing_note))
    }
}

private val NetworkMode.icon: Glyph
    get() = when (this) {
        NetworkMode.SYSTEM -> Glyph.Globe
        NetworkMode.COLD -> Glyph.Swap
        NetworkMode.HOT -> Glyph.Bolt
        NetworkMode.AGGREGATE -> Glyph.Layers
    }

@Composable
private fun ModeOption(mode: NetworkMode, selected: Boolean, enabled: Boolean, onSelect: () -> Unit) {
    val colors = MaterialTheme.colorScheme
    Surface(
        modifier = Modifier.fillMaxWidth().testTag("mode-${mode.wire}")
            .selectable(selected, enabled = enabled, role = Role.RadioButton, onClick = onSelect),
        color = if (selected) colors.primaryContainer else colors.surface,
        shape = RoundedCornerShape(20.dp),
        border = if (selected) BorderStroke(1.dp, colors.primary) else null,
    ) {
        Row(
            Modifier.padding(16.dp),
            horizontalArrangement = Arrangement.spacedBy(12.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Symbol(mode.icon)
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(stringResource(mode.label), style = MaterialTheme.typography.titleSmall)
                Caption(stringResource(mode.description))
            }
            RadioButton(selected, onClick = null, enabled = enabled)
        }
    }
}

@Composable
private fun NetworkTotals(link: TransportUsage) {
    val kind = when (link.kind) {
        "wifi" -> R.string.wifi
        "cellular" -> R.string.cellular
        else -> R.string.other_network
    }
    Panel {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            Symbol(if (link.kind == "wifi") Glyph.Wifi else Glyph.Globe)
            Column(Modifier.weight(1f)) {
                Text("${stringResource(kind)} #${link.id}", style = MaterialTheme.typography.titleSmall)
                Caption(stringResource(if (link.metered) R.string.metered else R.string.unmetered))
            }
            if (link.roaming) Text(stringResource(R.string.roaming), color = MaterialTheme.colorScheme.error)
        }
        Text(stringResource(R.string.transport_totals, amount(link.sent), amount(link.received)),
            style = MaterialTheme.typography.bodyMedium)
    }
}

@Composable
internal fun DataScreen(model: ClientModel) {
    val settings = model.settings
    if (settings == null) {
        Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
            Text(stringResource(R.string.policy_loading))
        }
        return
    }
    val saved = settings.policy
    val draft = model.networkDraft
    val live = model.status == Status.ACTIVE
    val usage = model.usage.takeIf { live }
    val limit = model.limitText.toLongOrNull()
    val invalid = model.limitText.isNotEmpty() && (limit == null || limit <= 0)
    val changed = draft.copy(limit = limit) != saved
    val permitted = draft.mode == NetworkMode.SYSTEM || draft.consent
    var confirmReset by rememberSaveable { mutableStateOf(false) }
    val revoke = { model.setNetworkPolicy(saved.copy(mode = NetworkMode.SYSTEM, consent = false)) }

    LazyColumn(
        modifier = Modifier.fillMaxSize().testTag("data-screen"),
        contentPadding = pageInsets,
        verticalArrangement = pageSpacing,
    ) {
        item("meter") { MeteredSummary(settings, usage, model.busy) { confirmReset = true } }
        item("mode-header") {
            SectionLabel(stringResource(R.string.network_mode))
            Spacer(Modifier.height(6.dp))
            Caption(stringResource(R.string.mode_requested, stringResource(saved.mode.label)))
            if (live) {
                val label = NetworkMode.entries.firstOrNull { it.wire == usage?.mode }?.label
                Caption(stringResource(R.string.mode_effective, stringResource(label ?: R.string.mode_unavailable)))
                model.networkNotice?.let { Text(stringResource(it), color = MaterialTheme.colorScheme.error) }
                usage?.reason?.let { Text(networkState(it), color = MaterialTheme.colorScheme.error) }
                usage?.egresses?.forEach { (peer, state) ->
                    Caption(stringResource(R.string.path_usage, peer, networkState(state)))
                }
            }
        }
        if (saved.consent) {
            item("revoke") {
                OutlinedButton(
                    onClick = revoke, modifier = Modifier.fillMaxWidth().testTag("revoke-consent"),
                    enabled = !model.busy,
                ) { Text(stringResource(R.string.revoke_consent)) }
            }
        }
        items(NetworkMode.entries, key = { it.wire }) { mode ->
            ModeOption(mode, draft.mode == mode, !model.busy) {
                if (draft.mode != mode) {
                    model.networkDraft = draft.copy(mode = mode, consent = mode == saved.mode && saved.consent)
                }
            }
        }
        if (draft.mode != NetworkMode.SYSTEM) {
            item("consent") {
                Panel {
                    Text(stringResource(R.string.charge_warning), color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.bodyMedium)
                    Setting(R.string.cellular_consent, draft.consent, "cellular-consent", !model.busy) {
                        if (!it && saved.consent) revoke() else model.networkDraft = draft.copy(consent = it)
                    }
                }
            }
        }
        item("cost-header") { SectionLabel(stringResource(R.string.cost_controls)) }
        item("cost") {
            Panel {
                Setting(R.string.allow_roaming, draft.allowRoaming, "roaming", !model.busy) {
                    model.networkDraft = draft.copy(allowRoaming = it)
                }
                HorizontalDivider()
                Setting(R.string.suppress_copies, draft.suppressCopies, "suppress-copies", !model.busy) {
                    model.networkDraft = draft.copy(suppressCopies = it)
                }
                OutlinedTextField(
                    value = model.limitText,
                    onValueChange = { input ->
                        if (input.length <= 19 && input.all { it in '0'..'9' }) model.limitText = input
                    },
                    modifier = Modifier.fillMaxWidth().testTag("metered-limit"),
                    label = { Text(stringResource(R.string.byte_limit)) },
                    supportingText = {
                        Column {
                            Text(stringResource(if (invalid) R.string.limit_error else R.string.limit_help))
                            if (!invalid && limit != null) {
                                Text(stringResource(R.string.data_limit, amount(limit)))
                            }
                        }
                    },
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                    enabled = !model.busy, isError = invalid, singleLine = true,
                )
            }
        }
        item("apply") {
            Button(
                onClick = { model.setNetworkPolicy(draft.copy(limit = limit)) },
                modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp).testTag("save-network"),
                enabled = !model.busy && permitted && !invalid && changed,
            ) { Text(stringResource(R.string.save_network)) }
        }
        if (live) {
            item("network-header") {
                SectionLabel(stringResource(R.string.transport_usage))
                if (usage?.networks.isNullOrEmpty()) Caption(stringResource(R.string.accounting_unavailable))
            }
            items(usage?.networks.orEmpty().asReversed(), key = { it.id }) { link -> NetworkTotals(link) }
        }
    }
    if (confirmReset) {
        AlertDialog(
            onDismissRequest = { confirmReset = false },
            title = { Text(stringResource(R.string.reset_metered)) },
            text = { Text(stringResource(R.string.reset_notice)) },
            confirmButton = {
                TextButton(onClick = {
                    confirmReset = false
                    model.resetUsage()
                }, enabled = !model.busy, modifier = Modifier.testTag("confirm-reset")) {
                    Text(stringResource(R.string.reset_metered))
                }
            },
            dismissButton = {
                TextButton(onClick = { confirmReset = false }) { Text(stringResource(android.R.string.cancel)) }
            },
        )
    }
}
