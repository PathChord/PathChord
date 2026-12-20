package org.pathchord.android

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import org.pathchord.android.IngressVpnService.Status

@Composable
private fun Emblem(icon: Glyph, large: Boolean = false) {
    Surface(
        shape = if (large) CircleShape else RoundedCornerShape(13.dp),
        color = MaterialTheme.colorScheme.primaryContainer,
    ) {
        Box(Modifier.size(if (large) 72.dp else 40.dp), contentAlignment = Alignment.Center) {
            Symbol(icon, Modifier.size(if (large) 34.dp else 21.dp), MaterialTheme.colorScheme.onPrimaryContainer)
        }
    }
}

@Composable
private fun Detail(text: String, error: Boolean = false) {
    Text(
        text, style = MaterialTheme.typography.bodySmall,
        color = if (error) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant,
    )
}

@Composable
private fun SearchField(query: String, label: String, tag: String, onChange: (String) -> Unit) {
    val clear = stringResource(R.string.library_clear_search)
    OutlinedTextField(
        value = query,
        onValueChange = { onChange(it.trimStart().take(255)) },
        singleLine = true,
        label = { Text(label) },
        leadingIcon = { Symbol(Glyph.Search) },
        trailingIcon = if (query.isBlank()) null else {
            {
                IconButton(
                    onClick = { onChange("") },
                    modifier = Modifier.semantics { contentDescription = clear },
                ) { Symbol(Glyph.Close) }
            }
        },
        shape = RoundedCornerShape(18.dp),
        modifier = Modifier.fillMaxWidth().testTag(tag),
    )
}

// Scrolling a lazy item back into view must not steal focus again.
@Composable
private fun rememberEntryFocus(): @Composable () -> Modifier {
    val requester = remember { FocusRequester() }
    var entered by remember { mutableStateOf(false) }
    return {
        LaunchedEffect(Unit) {
            if (!entered) {
                entered = true
                requester.requestFocus()
            }
        }
        Modifier.focusRequester(requester)
    }
}

@Composable
internal fun Profiles(model: ClientModel, onImport: () -> Unit, onStart: (ProfileSelection) -> Unit, expanded: Boolean) {
    PairingDialog(model)
    model.editingProfile?.let { source -> key(source) { ProfileEditor(model, source) } }
    val focusEntry = rememberEntryFocus()
    AdaptiveLists(expanded, "profiles-list", primary = {
        item {
            FilledTonalButton(
                onClick = onImport,
                enabled = !model.busy,
                modifier = focusEntry().fillMaxWidth().heightIn(min = 52.dp).testTag("import"),
            ) {
                Symbol(Glyph.Import, Modifier.size(20.dp), LocalContentColor.current)
                Spacer(Modifier.width(10.dp))
                Text(stringResource(R.string.import_yaml))
            }
        }
        item {
            OutlinedButton(
                onClick = model::showPairing,
                modifier = Modifier.fillMaxWidth().testTag("pair-egress"),
                enabled = model.identityReadable && !model.busy,
            ) { Text(stringResource(if (model.fingerprint == null) R.string.pair_generate else R.string.pair_title)) }
        }
        item { SectionLabel(stringResource(R.string.library_saved)) }
        items(model.profiles, key = { it.id }) { profile ->
            val selected = model.candidate?.id == profile.id
            val inUse = model.active?.id == profile.id
            Panel(
                Modifier.selectable(
                    selected = selected,
                    enabled = !model.busy && model.candidate != null,
                    role = Role.RadioButton,
                ) { model.candidate = model.candidate?.copy(id = profile.id) },
            ) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    Emblem(if (profile.id == ProfileStore.DEFAULT_ID) Glyph.Globe else Glyph.Profile)
                    Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                        Text(profileName(profile), style = MaterialTheme.typography.titleMedium)
                        if (inUse) {
                            Text(stringResource(R.string.in_use), style = MaterialTheme.typography.labelMedium,
                                color = MaterialTheme.colorScheme.primary)
                        } else if (profile.id != ProfileStore.DEFAULT_ID) {
                            Detail(stringResource(R.string.library_local, profile.id.take(8)))
                        }
                    }
                    RadioButton(selected = selected, onClick = null)
                }
                if (selected) TextButton(onClick = { model.editProfile(profile) }, enabled = !model.busy, modifier = Modifier.testTag("profile-edit")) {
                    Text(stringResource(R.string.editor_open))
                }
                if (profile.id == ProfileStore.DEFAULT_ID) Detail(stringResource(R.string.profile_notice))
            }
        }
        item {
            if (model.active != null && model.active != model.candidate) {
                Detail(stringResource(R.string.library_changes))
                Spacer(Modifier.height(8.dp))
            }
            Activate(model, onStart)
        }
    }) {
        item { Identity(model) }
    }
}

@Composable
private fun Identity(model: ClientModel) {
    val context = LocalContext.current
    val label = stringResource(R.string.identity)
    Panel {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            Symbol(Glyph.Key)
            Text(label, style = MaterialTheme.typography.titleMedium)
        }
        Detail(stringResource(R.string.identity_info))
        val fingerprint = model.fingerprint
        if (fingerprint != null) {
            Surface(
                shape = RoundedCornerShape(12.dp),
                color = MaterialTheme.colorScheme.surfaceContainer,
            ) {
                SelectionContainer {
                    Text(
                        fingerprint, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodyMedium,
                        modifier = Modifier.fillMaxWidth().padding(12.dp),
                    )
                }
            }
            OutlinedButton(
                onClick = {
                    val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                    clipboard.setPrimaryClip(ClipData.newPlainText(label, fingerprint))
                    // Android 13+ displays its own clipboard confirmation.
                    if (Build.VERSION.SDK_INT < 33) model.message = R.string.library_copied
                },
                modifier = Modifier.fillMaxWidth().testTag("copy-fingerprint"),
            ) {
                Symbol(Glyph.Copy, Modifier.size(18.dp))
                Spacer(Modifier.width(8.dp))
                Text(stringResource(R.string.library_copy))
            }
        } else if (model.identityReadable) {
            OutlinedButton(
                onClick = model::createIdentity, enabled = !model.busy,
                modifier = Modifier.fillMaxWidth().testTag("generate-identity"),
            ) { Text(stringResource(R.string.generate)) }
        } else if (!model.busy) Detail(stringResource(R.string.identity_failed), error = true)
    }
}

private val packageName = Regex("[a-zA-Z][a-zA-Z0-9_]*(\\.[a-zA-Z][a-zA-Z0-9_]*)+")

@Composable
internal fun Apps(model: ClientModel, onStart: (ProfileSelection) -> Unit, expanded: Boolean) {
    val plan = model.candidate ?: return
    var query by rememberSaveable { mutableStateOf("") }
    val ownId = LocalContext.current.packageName
    LaunchedEffect(Unit) { model.loadApps() }
    val visible = remember(model.apps, plan.packages) {
        val installed = model.apps.associateBy { it.id }
        val selected = plan.packages.sorted().map { installed[it] ?: AppInfo(it, it) }
        selected + model.apps.filter { it.id !in plan.packages }
    }
    val focusEntry = rememberEntryFocus()
    AdaptiveLists(expanded && plan.mode != CaptureMode.ALL, "apps-list", primary = {
        item {
            Panel {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    Emblem(Glyph.Apps)
                    Text(stringResource(R.string.capture), style = MaterialTheme.typography.titleMedium)
                }
                val entry = focusEntry()
                Column(Modifier.selectableGroup()) {
                    CaptureMode.entries.forEach { mode ->
                        val selected = mode == plan.mode
                        Row(
                            Modifier.fillMaxWidth().heightIn(min = 48.dp).testTag(mode.name)
                                .then(if (selected) entry else Modifier)
                                .selectable(selected, role = Role.RadioButton) {
                                    // Switching between inclusion and exclusion must never invert the same list.
                                    if (!selected) model.candidate = plan.copy(mode = mode, packages = emptySet())
                                },
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(12.dp),
                        ) {
                            RadioButton(selected = selected, onClick = null)
                            Text(stringResource(mode.label), style = MaterialTheme.typography.bodyLarge)
                        }
                    }
                }
                HorizontalDivider()
                Detail(stringResource(R.string.capture_note))
                if (plan.mode == CaptureMode.ALLOW && plan.packages.isEmpty()) {
                    Detail(stringResource(R.string.library_pick_app), error = true)
                }
                Activate(model, onStart)
            }
        }
    }) {
        if (plan.mode != CaptureMode.ALL) {
            item {
                SectionLabel(stringResource(R.string.chosen_apps, plan.packages.size))
                SearchField(query, stringResource(R.string.find_package), "package-search") { query = it }
                val manual = query.trim()
                if (manual != ownId && packageName.matches(manual) && visible.none { it.id == manual }) {
                    TextButton(onClick = {
                        model.candidate = plan.copy(packages = plan.packages + manual)
                        query = ""
                    }) {
                        Symbol(Glyph.Plus, Modifier.size(18.dp))
                        Spacer(Modifier.width(8.dp))
                        Text(stringResource(R.string.add_package, manual))
                    }
                }
            }
            val matches = visible.filter { it.name.contains(query, true) || it.id.contains(query, true) }
            if (matches.isEmpty() && query.isNotBlank()) {
                item { Detail(stringResource(R.string.library_no_apps)) }
            }
            items(matches, key = { it.id }) { app ->
                val checked = app.id in plan.packages
                Panel(
                    Modifier.toggleable(checked, role = Role.Checkbox) {
                        val packages = if (it) plan.packages + app.id else plan.packages - app.id
                        model.candidate = plan.copy(packages = packages)
                    },
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                        Column(Modifier.weight(1f)) {
                            Text(app.name, style = MaterialTheme.typography.titleSmall)
                            if (app.name != app.id) Detail(app.id)
                        }
                        Checkbox(checked = checked, onCheckedChange = null)
                    }
                }
            }
        }
    }
}

@Composable
private fun ProviderRow(provider: Provider, busy: Boolean, refresh: () -> Unit) {
    val label = when {
        !provider.enabled -> R.string.library_disabled
        provider.state == "healthy" -> R.string.library_healthy
        provider.state == "queued" -> R.string.library_queued
        provider.state == "failed" -> R.string.library_refresh_failed
        else -> R.string.library_idle
    }
    Panel {
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            Emblem(Glyph.Globe)
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                Text(provider.id, style = MaterialTheme.typography.titleMedium)
                Detail(stringResource(R.string.library_provider_summary, stringResource(label), provider.count),
                    error = provider.enabled && provider.state == "failed")
            }
            val description = stringResource(R.string.refresh)
            FilledTonalIconButton(
                onClick = refresh,
                enabled = provider.enabled && !busy && provider.state != "queued",
                modifier = Modifier.semantics { contentDescription = description },
            ) { Symbol(Glyph.Refresh, tint = LocalContentColor.current) }
        }
    }
}

@Composable
private fun NodeRow(node: Node, busy: Boolean, choose: () -> Unit) {
    val state = when (node.state) {
        "up" -> R.string.library_up
        "down" -> R.string.library_down
        "degraded" -> R.string.library_degraded
        else -> R.string.library_unknown
    }
    Panel {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            Emblem(Glyph.Nodes)
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                Text(node.id, style = MaterialTheme.typography.titleSmall)
                val details = listOfNotNull(node.protocol?.uppercase(), stringResource(state))
                Detail(details.joinToString(" · "), error = node.state == "down")
            }
            node.rttMs?.let {
                Text(stringResource(R.string.library_rtt, it), style = MaterialTheme.typography.labelLarge,
                    color = MaterialTheme.colorScheme.primary, fontWeight = FontWeight.Bold)
            }
        }
        node.diagnostic?.let { Detail(it, error = true) }
        if (!node.eligible && !node.selected) {
            Detail(stringResource(R.string.library_ineligible))
        } else {
            FilterChip(
                selected = node.selected,
                enabled = !busy,
                onClick = choose,
                label = { Text(stringResource(if (node.selected) R.string.clear else R.string.prefer)) },
                leadingIcon = if (node.selected) { { Symbol(Glyph.Check, Modifier.size(16.dp)) } } else null,
            )
        }
    }
}

@Composable
internal fun Nodes(model: ClientModel, onStart: (ProfileSelection) -> Unit, expanded: Boolean) {
    val snapshot = model.snapshot
    var query by rememberSaveable { mutableStateOf("") }
    AdaptiveLists(expanded && snapshot != null && model.status == Status.ACTIVE, "nodes-list", primary = {
        if (model.status != Status.ACTIVE) {
            item {
                Panel {
                    Spacer(Modifier.height(8.dp))
                    Box(Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) { Emblem(Glyph.Nodes, large = true) }
                    Text(stringResource(R.string.start_to_manage), style = MaterialTheme.typography.titleMedium,
                        textAlign = androidx.compose.ui.text.style.TextAlign.Center,
                        modifier = Modifier.fillMaxWidth().padding(vertical = 8.dp))
                    Activate(model, onStart)
                }
            }
            return@AdaptiveLists
        }
        if (snapshot == null) {
            item { Detail(stringResource(R.string.no_snapshot)) }
            return@AdaptiveLists
        }
        item { SectionLabel(stringResource(R.string.subscriptions)) }
        if (snapshot.subscriptions.isEmpty()) item { Panel { Detail(stringResource(R.string.no_subscriptions)) } }
        items(snapshot.subscriptions, key = { "provider:${it.id}" }) { provider ->
            ProviderRow(provider, model.busy) {
                model.command(Action.REFRESH, snapshot.generation, provider.id)
            }
        }
    }) {
        if (snapshot == null || model.status != Status.ACTIVE) return@AdaptiveLists
        item {
            SectionLabel(stringResource(R.string.nodes))
            Panel {
                Detail(stringResource(R.string.node_note))
                if (snapshot.nodes.isNotEmpty()) {
                    OutlinedButton(
                        onClick = { model.command(Action.PROBE, snapshot.generation) },
                        modifier = Modifier.fillMaxWidth(), enabled = !model.busy,
                    ) {
                        Symbol(Glyph.Pulse, Modifier.size(18.dp))
                        Spacer(Modifier.width(8.dp))
                        Text(stringResource(R.string.probe))
                    }
                    SearchField(query, stringResource(R.string.library_find_node), "node-search") { query = it }
                }
            }
        }
        val matches = snapshot.nodes.filter { it.id.contains(query, true) || it.protocol?.contains(query, true) == true }
        if (matches.isEmpty()) {
            item { Detail(stringResource(if (snapshot.nodes.isEmpty()) R.string.no_nodes else R.string.library_no_nodes)) }
        }
        items(matches, key = { "node:${it.id}" }) { node ->
            NodeRow(node, model.busy) {
                model.command(Action.SELECT, snapshot.generation, node.id)
            }
        }
    }
}
