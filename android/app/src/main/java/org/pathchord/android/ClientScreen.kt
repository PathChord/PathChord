package org.pathchord.android

import android.text.format.Formatter
import androidx.compose.foundation.clickable
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import kotlinx.coroutines.flow.collectLatest
import org.pathchord.android.IngressVpnService.Status

internal enum class Page(val title: Int) {
    OVERVIEW(R.string.overview), PROFILES(R.string.profiles), NODES(R.string.nodes), APPS(R.string.apps), DATA(R.string.data_tab)
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun ClientScreen(
    model: ClientModel,
    onImport: () -> Unit,
    onStart: (ProfileSelection) -> Unit,
    onStop: () -> Unit,
) {
    val colors = if (isSystemInDarkTheme()) {
        darkColorScheme(primary = Color(0xFF81DECB), onPrimary = Color(0xFF00382F), surface = Color(0xFF101C20))
    } else {
        lightColorScheme(primary = Color(0xFF00685C), surface = Color(0xFFF4F8F8), onSurface = Color(0xFF112B31))
    }
    val snack = remember { SnackbarHostState() }
    var page by rememberSaveable { mutableStateOf(Page.OVERVIEW) }
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    LaunchedEffect(model, lifecycle) {
        lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) {
            // Cancel and join the previous read before sampling the newly visible tab.
            snapshotFlow { page }.collectLatest { model.observe(it) }
        }
    }
    val context = LocalContext.current
    LaunchedEffect(model.message) {
        model.message?.let {
            snack.showSnackbar(context.getString(it))
            model.message = null
        }
    }

    MaterialTheme(colorScheme = colors) {
        Scaffold(
            containerColor = colors.surface,
            snackbarHost = { SnackbarHost(snack) },
        ) { padding ->
            Column(
                Modifier.padding(padding).imePadding().fillMaxSize()
                    .wrapContentSize(Alignment.TopCenter).widthIn(max = 760.dp).fillMaxSize(),
            ) {
                Row(
                    Modifier.fillMaxWidth().padding(horizontal = 20.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text("PathChord", style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold,
                        modifier = Modifier.weight(1f))
                    if (model.status == Status.ACTIVE) Text(
                        stringResource(if (model.network) R.string.online else R.string.offline),
                        color = colors.primary, style = MaterialTheme.typography.labelLarge,
                    )
                }
                PrimaryTabRow(selectedTabIndex = page.ordinal) {
                    Page.entries.forEach { tab ->
                        Tab(
                            selected = page == tab,
                            onClick = { page = tab },
                            modifier = Modifier.testTag(tab.name).heightIn(min = 48.dp),
                        ) {
                            Text(stringResource(tab.title), style = MaterialTheme.typography.labelLarge)
                        }
                    }
                }
                if (model.busy || model.status == Status.STARTING || model.status == Status.STOPPING) {
                    LinearProgressIndicator(Modifier.fillMaxWidth())
                }
                if (model.activationError) {
                    Text(stringResource(R.string.activation_failed), color = colors.error,
                        modifier = Modifier.padding(horizontal = 20.dp, vertical = 6.dp))
                }
                when (page) {
                    Page.OVERVIEW -> Overview(model, onStart, onStop)
                    Page.PROFILES -> Profiles(model, onImport, onStart)
                    Page.NODES -> Nodes(model)
                    Page.APPS -> Apps(model, onStart)
                    Page.DATA -> DataScreen(model)
                }
            }
        }
    }
}

@Composable
private fun Heading(label: String) {
    Text(label, fontWeight = FontWeight.SemiBold, style = MaterialTheme.typography.titleMedium,
        modifier = Modifier.padding(top = 8.dp))
}

@Composable
private fun Summary(title: String, detail: String, trailing: @Composable () -> Unit = {}) {
    Row(Modifier.fillMaxWidth().padding(vertical = 4.dp), verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f).padding(end = 8.dp)) {
            Text(title, style = MaterialTheme.typography.titleSmall, maxLines = 2, overflow = TextOverflow.Ellipsis)
            Text(detail, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        trailing()
    }
}

private val spacing = Arrangement.spacedBy(12.dp)
private val insets = PaddingValues(20.dp)
private val mint = Color(0xFF83F0CD)

@Composable
private fun Overview(model: ClientModel, onStart: (ProfileSelection) -> Unit, onStop: () -> Unit) {
    val live = model.status == Status.ACTIVE
    val selection = if (live) model.active else model.candidate
    val name = model.profiles.find { it.id == selection?.id }?.name
    val context = LocalContext.current
    val sample = model.snapshot
    LazyColumn(contentPadding = insets, verticalArrangement = spacing) {
        item {
            Surface(color = Color(0xFF10343F), contentColor = Color.White, shape = RoundedCornerShape(24.dp)) {
                Column(Modifier.fillMaxWidth().padding(20.dp), verticalArrangement = spacing) {
                    Text(
                        stringResource(when (model.status) {
                            Status.STOPPED -> R.string.inactive
                            Status.ACTIVE -> R.string.active
                            Status.STARTING -> R.string.starting
                            Status.STOPPING -> R.string.stopping
                            Status.DENIED -> R.string.denied
                            Status.FAILED -> R.string.failed
                        }), color = mint, style = MaterialTheme.typography.titleMedium,
                        modifier = Modifier.testTag("status"),
                    )
                    Text(name ?: "—", style = MaterialTheme.typography.headlineSmall, maxLines = 2,
                        overflow = TextOverflow.Ellipsis)
                    selection?.let {
                        Text(stringResource(it.mode.label) +
                            if (it.mode == CaptureMode.ALL) "" else " · ${it.packages.size}")
                        if (it.id == ProfileStore.DEFAULT_ID) {
                            Text(stringResource(R.string.profile_notice), style = MaterialTheme.typography.bodySmall)
                        }
                    }
                    if (live || model.status == Status.STARTING) {
                        OutlinedButton(onClick = onStop, modifier = Modifier.fillMaxWidth().testTag("stop")) {
                            Text(stringResource(R.string.stop), color = Color.White)
                        }
                    } else {
                        Activate(model, onStart, highlighted = true)
                    }
                }
            }
        }
        if (live && sample == null) {
            item { Text(stringResource(R.string.no_snapshot)) }
        }
        if (sample != null && live) {
            item {
                Heading(stringResource(R.string.payload_bytes))
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                    listOf(R.string.sent to sample.sent, R.string.received to sample.received).forEach { (label, size) ->
                        Column {
                            Text(stringResource(label), style = MaterialTheme.typography.labelMedium)
                            Text(Formatter.formatShortFileSize(context, size), style = MaterialTheme.typography.titleLarge)
                        }
                    }
                }
            }
            item {
                Text(stringResource(R.string.topology, sample.readyPaths, sample.sessions, sample.streams))
                HorizontalDivider(Modifier.padding(top = 16.dp))
                Heading(stringResource(R.string.connections))
            }
            if (sample.connections.isEmpty()) item { Text(stringResource(R.string.no_connections)) }
            items(sample.connections) { flow ->
                Summary(flow.target, "${flow.protocol} · ${flow.state}") {
                    Text("↑ ${Formatter.formatShortFileSize(context, flow.sent)}\n↓ ${Formatter.formatShortFileSize(context, flow.received)}",
                        style = MaterialTheme.typography.labelMedium)
                }
            }
        }
    }
}

@Composable
private fun Activate(model: ClientModel, onStart: (ProfileSelection) -> Unit, highlighted: Boolean = false) {
    val plan = model.candidate
    val enabled = plan != null && !model.busy && plan != model.active &&
        model.status != Status.STARTING && model.status != Status.STOPPING &&
        (plan.mode != CaptureMode.ALLOW || plan.packages.isNotEmpty())
    Button(
        onClick = { plan?.let(onStart) },
        modifier = Modifier.fillMaxWidth().testTag("activate"),
        colors = if (highlighted) ButtonDefaults.buttonColors(mint, Color(0xFF10343F))
            else ButtonDefaults.buttonColors(),
        enabled = enabled,
    ) {
        Text(stringResource(if (model.status == Status.ACTIVE) R.string.apply else R.string.start))
    }
}

@Composable
private fun Profiles(model: ClientModel, onImport: () -> Unit, onStart: (ProfileSelection) -> Unit) {
    LazyColumn(contentPadding = insets, verticalArrangement = spacing) {
        item {
            OutlinedButton(onClick = onImport, enabled = !model.busy,
                modifier = Modifier.fillMaxWidth().testTag("import")) {
                Text(stringResource(R.string.import_yaml))
            }
            Heading(stringResource(R.string.profiles))
        }
        items(model.profiles, key = { it.id }) { profile ->
            val selected = model.candidate?.id == profile.id
            Row(
                Modifier.fillMaxWidth().heightIn(min = 48.dp).clickable(enabled = !model.busy) {
                    model.candidate = model.candidate?.copy(id = profile.id)
                }, verticalAlignment = Alignment.CenterVertically,
            ) {
                RadioButton(selected, onClick = null, modifier = Modifier.padding(end = 16.dp))
                Summary(profile.name, if (profile.id == ProfileStore.DEFAULT_ID)
                    stringResource(R.string.profile_notice) else profile.id.take(8)) {
                    if (model.active?.id == profile.id) Text(stringResource(R.string.in_use))
                }
            }
        }
        item {
            Activate(model, onStart)
            HorizontalDivider(Modifier.padding(top = 16.dp))
            Heading(stringResource(R.string.identity))
        }
        item {
            Text(stringResource(R.string.identity_info), style = MaterialTheme.typography.bodyMedium)
            val fingerprint = model.fingerprint
            if (fingerprint != null) {
                SelectionContainer {
                    Text(fingerprint, fontFamily = FontFamily.Monospace, modifier = Modifier.padding(top = 12.dp))
                }
            } else if (model.identityReadable) {
                TextButton(onClick = model::createIdentity, enabled = !model.busy) {
                    Text(stringResource(R.string.generate))
                }
            } else if (!model.busy) {
                Text(stringResource(R.string.identity_failed), color = MaterialTheme.colorScheme.error)
            }
        }
    }
}

private val CaptureMode.label: Int
    get() = when (this) {
        CaptureMode.ALL -> R.string.all_apps
        CaptureMode.ALLOW -> R.string.allow
        CaptureMode.DENY -> R.string.deny
    }

@Composable
private fun Apps(model: ClientModel, onStart: (ProfileSelection) -> Unit) {
    val plan = model.candidate ?: return
    var query by rememberSaveable { mutableStateOf("") }
    val ownId = LocalContext.current.packageName
    LaunchedEffect(Unit) { model.loadApps() }
    val visible = remember(model.apps, plan.packages) {
        val installed = model.apps.associateBy { it.id }
        val selected = plan.packages.sorted().map { installed[it] ?: AppInfo(it, it) }
        selected + model.apps.filter { it.id !in plan.packages }
    }
    LazyColumn(contentPadding = insets, verticalArrangement = spacing) {
        item {
            Heading(stringResource(R.string.capture))
            CaptureMode.entries.forEach { mode ->
                Row(
                    Modifier.fillMaxWidth().heightIn(min = 48.dp).testTag(mode.name).clickable {
                        if (mode != plan.mode) {
                            // Never invert a previous selection when switching list semantics.
                            model.candidate = plan.copy(mode = mode, packages = emptySet())
                        }
                    },
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    RadioButton(selected = mode == plan.mode, onClick = null)
                    Text(stringResource(mode.label), modifier = Modifier.padding(start = 12.dp))
                }
            }
            Text(stringResource(R.string.capture_note), style = MaterialTheme.typography.bodySmall)
            Activate(model, onStart)
        }
        if (plan.mode != CaptureMode.ALL) {
            item {
                OutlinedTextField(
                    value = query, onValueChange = { query = it.trimStart().take(255) },
                    label = { Text(stringResource(R.string.find_package)) }, singleLine = true,
                    modifier = Modifier.fillMaxWidth().testTag("package-search"),
                )
                val manual = query.trim()
                if (manual != ownId && manual.matches(Regex("[a-zA-Z][a-zA-Z0-9_]*(\\.[a-zA-Z][a-zA-Z0-9_]*)+")) &&
                    visible.none { it.id == manual }
                ) {
                    TextButton(onClick = {
                        model.candidate = plan.copy(packages = plan.packages + manual)
                        query = ""
                    }) { Text(stringResource(R.string.add_package, manual)) }
                }
                Heading(stringResource(R.string.chosen_apps, plan.packages.size))
            }
            items(visible.filter { it.name.contains(query, true) || it.id.contains(query, true) }, key = { it.id }) { app ->
                val checked = app.id in plan.packages
                Row(Modifier.fillMaxWidth().heightIn(min = 48.dp).clickable {
                    val next = if (checked) plan.packages - app.id else plan.packages + app.id
                    model.candidate = plan.copy(packages = next)
                }, verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(checked, null, modifier = Modifier.padding(end = 16.dp))
                    Summary(app.name, app.id)
                }
            }
        }
    }
}

@Composable
private fun Nodes(model: ClientModel) {
    val sample = model.snapshot
    LazyColumn(contentPadding = insets, verticalArrangement = spacing) {
        if (sample == null || model.status != Status.ACTIVE) {
            item { Text(stringResource(R.string.start_to_manage)) }
            return@LazyColumn
        }
        item { Heading(stringResource(R.string.subscriptions)) }
        if (sample.subscriptions.isEmpty()) item { Text(stringResource(R.string.no_subscriptions)) }
        items(sample.subscriptions) { provider ->
            Summary(provider.id, "${provider.state} · ${provider.count}") {
                TextButton(enabled = provider.enabled && !model.busy, onClick = {
                    model.command(Action.REFRESH, sample.generation, provider.id)
                }) { Text(stringResource(R.string.refresh)) }
            }
        }
        item {
            HorizontalDivider()
            Heading(stringResource(R.string.nodes))
            Text(stringResource(R.string.node_note), style = MaterialTheme.typography.bodySmall)
        }
        if (sample.nodes.isEmpty()) item { Text(stringResource(R.string.no_nodes)) }
        else item {
            OutlinedButton(enabled = !model.busy, onClick = { model.command(Action.PROBE, sample.generation) }) {
                Text(stringResource(R.string.probe))
            }
        }
        items(sample.nodes) { node ->
            val details = listOfNotNull(node.protocol, node.state, node.rttMs?.let { "$it ms" }, node.diagnostic)
            Summary(node.id, details.joinToString(" · ")) {
                TextButton(enabled = !model.busy && (node.eligible || node.selected), onClick = {
                    model.command(Action.SELECT, sample.generation, node.id)
                }) { Text(stringResource(if (node.selected) R.string.clear else R.string.prefer)) }
            }
        }
    }
}
