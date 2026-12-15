package org.pathchord.android

import android.text.format.Formatter
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import org.pathchord.android.IngressVpnService.Status

@Composable
private fun amount(bytes: Long) = Formatter.formatShortFileSize(LocalContext.current, bytes)

@Composable
private fun Setting(label: Int, checked: Boolean, tag: String, change: (Boolean) -> Unit) {
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Text(stringResource(label), modifier = Modifier.weight(1f).padding(end = 12.dp))
        Switch(checked, change, modifier = Modifier.testTag(tag))
    }
}

@Composable
internal fun DataScreen(model: ClientModel) {
    val settings = model.settings
    if (settings == null) {
        Text(stringResource(R.string.policy_loading), modifier = Modifier.padding(20.dp))
        return
    }
    val draft = model.networkDraft
    val usage = model.usage
    val live = model.status == Status.ACTIVE
    val limit = model.limitText.toLongOrNull()
    val invalid = model.limitText.isNotEmpty() && (limit == null || limit <= 0)
    val changed = draft.copy(limit = limit) != settings.policy
    val permitted = draft.mode == NetworkMode.SYSTEM || draft.consent
    var confirmReset by remember { mutableStateOf(false) }

    LazyColumn(
        modifier = Modifier.testTag("data-screen"),
        contentPadding = PaddingValues(20.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            Text(stringResource(R.string.network_mode), style = MaterialTheme.typography.titleLarge)
            Text(stringResource(R.string.mode_requested, stringResource(settings.policy.mode.label)))
            if (live) {
                val label = NetworkMode.entries.firstOrNull { it.wire == usage?.mode }?.label
                Text(stringResource(R.string.mode_effective, stringResource(label ?: R.string.mode_unavailable)))
                model.networkNotice?.let { Text(stringResource(it), color = MaterialTheme.colorScheme.error) }
                if (usage?.blocked == true) {
                    Text(stringResource(R.string.metered_blocked), color = MaterialTheme.colorScheme.error)
                }
                usage?.reason?.let { Text(it.replace('_', ' '), color = MaterialTheme.colorScheme.error) }
                usage?.egresses?.forEach { (peer, state) ->
                    Text(stringResource(R.string.path_usage, peer, state.replace('_', ' ')))
                }
            }
            if (settings.policy.consent) {
                OutlinedButton(
                    onClick = { model.setNetworkPolicy(settings.policy.copy(mode = NetworkMode.SYSTEM, consent = false)) },
                    modifier = Modifier.fillMaxWidth().testTag("revoke-consent"),
                    enabled = !model.busy,
                ) { Text(stringResource(R.string.revoke_consent)) }
            }
        }
        items(NetworkMode.entries, key = { it.wire }) { mode ->
            Row(
                Modifier.fillMaxWidth().testTag("mode-${mode.wire}").clickable {
                    if (draft.mode != mode) {
                        model.networkDraft = draft.copy(mode = mode,
                            consent = mode == settings.policy.mode && settings.policy.consent)
                    }
                }.padding(vertical = 8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                RadioButton(selected = draft.mode == mode, onClick = null,
                    modifier = Modifier.padding(end = 16.dp))
                Column {
                    Text(stringResource(mode.label), style = MaterialTheme.typography.titleSmall)
                    Text(stringResource(mode.description), style = MaterialTheme.typography.bodySmall)
                }
            }
        }
        if (draft.mode != NetworkMode.SYSTEM) {
            item {
                Text(stringResource(R.string.charge_warning), color = MaterialTheme.colorScheme.error)
                Setting(R.string.cellular_consent, draft.consent, "cellular-consent") {
                    if (!it && settings.policy.consent) {
                        model.setNetworkPolicy(settings.policy.copy(mode = NetworkMode.SYSTEM, consent = false))
                    } else {
                        model.networkDraft = draft.copy(consent = it)
                    }
                }
            }
        }
        item {
            HorizontalDivider()
            Text(stringResource(R.string.cost_controls), style = MaterialTheme.typography.titleMedium)
            Setting(R.string.allow_roaming, draft.allowRoaming, "roaming") {
                model.networkDraft = draft.copy(allowRoaming = it)
            }
            Setting(R.string.suppress_copies, draft.suppressCopies, "suppress-copies") {
                model.networkDraft = draft.copy(suppressCopies = it)
            }
            OutlinedTextField(
                value = model.limitText,
                onValueChange = { input -> if (input.length <= 19 && input.all { it in '0'..'9' }) model.limitText = input },
                modifier = Modifier.fillMaxWidth().testTag("metered-limit"),
                label = { Text(stringResource(R.string.byte_limit)) },
                supportingText = { Text(stringResource(if (invalid) R.string.limit_error else R.string.limit_help)) },
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                isError = invalid, singleLine = true,
            )
            Button(
                onClick = { model.setNetworkPolicy(draft.copy(limit = limit)) },
                modifier = Modifier.fillMaxWidth().testTag("save-network"),
                enabled = !model.busy && permitted && !invalid && changed,
            ) { Text(stringResource(R.string.save_network)) }
        }
        item {
            HorizontalDivider()
            Text(stringResource(R.string.metered_usage), style = MaterialTheme.typography.titleMedium)
            val used = usage?.used ?: settings.used
            Text(stringResource(R.string.usage_total, amount(used)))
            val remaining = usage?.remaining ?: settings.policy.limit?.let { (it - used).coerceAtLeast(0) }
            Text(if (remaining == null) stringResource(R.string.no_limit)
                else stringResource(R.string.remaining, amount(remaining)))
            Text(stringResource(R.string.billing_note), style = MaterialTheme.typography.bodySmall)
            OutlinedButton(
                onClick = { confirmReset = true }, modifier = Modifier.testTag("reset-metered"),
                enabled = !model.busy,
            ) { Text(stringResource(R.string.reset_metered)) }
        }
        if (live) {
            item {
                Text(stringResource(R.string.transport_usage), style = MaterialTheme.typography.titleMedium)
                if (usage?.networks.isNullOrEmpty()) Text(stringResource(R.string.accounting_unavailable))
            }
            items(usage?.networks.orEmpty(), key = { it.id }) { link ->
                val kind = when (link.kind) {
                    "wifi" -> R.string.wifi
                    "cellular" -> R.string.cellular
                    else -> R.string.other_network
                }
                Column {
                    Text("${stringResource(kind)} #${link.id} · " +
                        stringResource(if (link.metered) R.string.metered else R.string.unmetered) +
                        if (link.roaming) " · ${stringResource(R.string.roaming)}" else "")
                    Text(stringResource(R.string.transport_totals, amount(link.sent), amount(link.received)),
                        style = MaterialTheme.typography.bodyMedium)
                }
            }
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
                }, modifier = Modifier.testTag("confirm-reset")) { Text(stringResource(R.string.reset_metered)) }
            },
            dismissButton = {
                TextButton(onClick = { confirmReset = false }) { Text(stringResource(android.R.string.cancel)) }
            },
        )
    }
}
