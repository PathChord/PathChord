package org.pathchord.android

import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties

private const val MAX_RULES = 128
private const val MAX_VALUES = 64
private val supportsOwner get() = Build.VERSION.SDK_INT >= 29

internal val actions = mapOf(
    "egress" to R.string.route_egress, "proxy" to R.string.route_proxy,
    "group" to R.string.route_group, "direct" to R.string.route_direct, "reject" to R.string.route_reject,
)
private val protocols = mapOf("any" to R.string.route_any, "tcp" to R.string.route_tcp, "udp" to R.string.route_udp)

private fun DeviceRule.catchAll() = protocol == "any" && apps.isEmpty() && hosts.isEmpty() &&
    networks.isEmpty() && ports.isEmpty() && geoIps.isEmpty() && geoSites.isEmpty()

// Do not let inserting, enabling or moving a rule hide other enabled rules.
private fun List<DeviceRule>.reachable(): Boolean {
    val first = indexOfFirst { it.enabled && it.catchAll() }
    return first < 0 || first == indexOfLast { it.enabled }
}

private fun List<DeviceRule>.move(from: Int, to: Int): List<DeviceRule>? {
    if (to !in indices) return null
    val next = toMutableList()
    next.add(to, next.removeAt(from))
    return next.takeIf { it.reachable() }
}

@Composable
private fun Note(text: String, error: Boolean = false) {
    Text(text, style = MaterialTheme.typography.bodySmall,
        color = if (error) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant)
}

@Composable
internal fun RoutesScreen(model: ClientModel, expanded: Boolean) {
    val profileId = model.candidate?.id
    if (!model.routesReady || profileId == null) {
        Box(Modifier.fillMaxSize().padding(20.dp), contentAlignment = Alignment.Center) {
            if (model.busy) CircularProgressIndicator() else Note(stringResource(R.string.route_unavailable))
        }
        return
    }
    key(profileId) {
        val rules = model.rules
        val active = model.active?.id == profileId && !model.routesPending && model.snapshot != null
        fun edit(rule: DeviceRule) {
            model.ruleDraft = RuleDraft(profileId, rule)
        }
        var remove by remember { mutableStateOf<DeviceRule?>(null) }
        val profile = model.profiles.firstOrNull { it.id == profileId }
        AdaptiveLists(expanded && rules.isNotEmpty(), "routes-list", primary = {
            item("summary") {
                Panel {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        Symbol(Glyph.Swap)
                        Text(profile?.let { profileName(it) } ?: "—", Modifier.weight(1f),
                            style = MaterialTheme.typography.titleMedium, maxLines = 2, overflow = TextOverflow.Ellipsis)
                        Text(stringResource(R.string.route_enabled_count, rules.count { it.enabled }, rules.size),
                            color = MaterialTheme.colorScheme.primary, style = MaterialTheme.typography.labelLarge)
                    }
                    Note(stringResource(R.string.route_order))
                    if (model.routesPending) Note(stringResource(R.string.route_pending), error = true)
                    if (active && model.routeMisses > 0) {
                        Note(stringResource(R.string.route_misses, model.routeMisses), error = true)
                    }
                    Button(
                        onClick = { edit(DeviceRule()) },
                        enabled = !model.busy && rules.size < MAX_RULES,
                        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp).testTag("route-add"),
                    ) {
                        Symbol(Glyph.Plus, Modifier.size(18.dp), LocalContentColor.current)
                        Spacer(Modifier.width(8.dp))
                        Text(stringResource(R.string.route_add))
                    }
                    if (rules.size >= MAX_RULES) Note(stringResource(R.string.route_limit, MAX_RULES))
                }
            }
            if (expanded && rules.isNotEmpty()) item("files") { GeoFiles(model) }
        }) {
            itemsIndexed(rules, key = { _, rule -> rule.id }) { i, rule ->
                val up = rules.move(i, i - 1)
                val down = rules.move(i, i + 1)
                val toggled = rules.toMutableList().apply { this[i] = rule.copy(enabled = !rule.enabled) }
                val canToggle = rule.enabled || (supportsOwner || rule.apps.isEmpty()) && toggled.reachable()
                Panel(Modifier.testTag("route-row-$i")) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                        Surface(
                            color = MaterialTheme.colorScheme.primaryContainer,
                            shape = RoundedCornerShape(12.dp),
                        ) {
                            Text((i + 1).toString(), Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                                fontWeight = FontWeight.Bold, color = MaterialTheme.colorScheme.onPrimaryContainer)
                        }
                        Column(Modifier.weight(1f)) {
                            Text(stringResource(actions.getValue(rule.action)), style = MaterialTheme.typography.titleMedium)
                            if (rule.targets.isNotEmpty()) {
                                Text(rule.targets.joinToString(", "), style = MaterialTheme.typography.bodyMedium,
                                    maxLines = 2, overflow = TextOverflow.Ellipsis)
                            }
                        }
                        val toggle = stringResource(R.string.route_toggle, i + 1)
                        Switch(checked = rule.enabled, enabled = !model.busy && canToggle,
                            modifier = Modifier.testTag("route-enable-$i").semantics { contentDescription = toggle },
                            onCheckedChange = { model.saveRules(toggled) })
                    }
                    RuleSummary(rule)
                    if (!canToggle) Note(stringResource(if (!supportsOwner && rule.apps.isNotEmpty())
                        R.string.route_old_android else R.string.route_shadowed), error = true)
                    if (active && rule.enabled) Note(stringResource(R.string.route_hits, model.routeHits[rule.id] ?: 0L))
                    HorizontalDivider()
                    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                        RouteIcon(Glyph.Up, R.string.route_up, "route-up-$i", up != null && !model.busy) {
                            up?.let { model.saveRules(it) }
                        }
                        RouteIcon(Glyph.Down, R.string.route_down, "route-down-$i", down != null && !model.busy) {
                            down?.let { model.saveRules(it) }
                        }
                        Spacer(Modifier.weight(1f))
                        TextButton({ edit(rule) }, enabled = !model.busy, modifier = Modifier.testTag("route-edit-$i")) {
                            Text(stringResource(R.string.route_edit))
                        }
                        TextButton({ remove = rule }, enabled = !model.busy, modifier = Modifier.testTag("route-delete-$i")) {
                            Text(stringResource(R.string.route_delete), color = MaterialTheme.colorScheme.error)
                        }
                    }
                }
            }
            if (!expanded || rules.isEmpty()) item("files") { GeoFiles(model) }
        }
        model.ruleDraft?.takeIf { it.profileId == profileId }?.let { draft ->
            CompositionLocalProvider(LocalDraft provides draft) {
                RuleEditor(model, draft) { model.ruleDraft = null }
            }
        }
        remove?.let { rule ->
            AlertDialog(
                onDismissRequest = { remove = null },
                title = { Text(stringResource(R.string.route_delete_title)) },
                text = { RuleSummary(rule) },
                confirmButton = {
                    TextButton({
                        model.saveRules(rules.filterNot { it.id == rule.id })
                        remove = null
                    }, modifier = Modifier.testTag("route-confirm-delete"), enabled = !model.busy) {
                        Text(stringResource(R.string.route_delete))
                    }
                },
                dismissButton = {
                    TextButton({ remove = null }) { Text(stringResource(android.R.string.cancel)) }
                },
            )
        }
    }
}

@Composable
private fun RouteIcon(icon: Glyph, label: Int, tag: String, enabled: Boolean, onClick: () -> Unit) {
    val description = stringResource(label)
    IconButton(onClick, Modifier.testTag(tag).semantics { contentDescription = description }, enabled = enabled) {
        Symbol(icon, Modifier.size(20.dp), LocalContentColor.current)
    }
}

@Composable
internal fun RuleSummary(rule: DeviceRule) {
    val facts = listOfNotNull(
        rule.apps.takeIf { it.isNotEmpty() }?.joinToString(", "),
        rule.hosts.takeIf { it.isNotEmpty() }?.joinToString(", "),
        rule.networks.takeIf { it.isNotEmpty() }?.joinToString(", "),
        rule.geoIps.takeIf { it.isNotEmpty() }?.joinToString(", ", "GeoIP "),
        rule.geoSites.takeIf { it.isNotEmpty() }?.joinToString(", ", "GeoSite "),
        rule.protocol.takeUnless { it == "any" }?.uppercase(),
        rule.ports.takeIf { it.isNotEmpty() }?.joinToString(", ", stringResource(R.string.route_ports) + " "),
    )
    if (facts.isEmpty()) Note(stringResource(R.string.route_match_all), error = rule.enabled)
    else Text(facts.joinToString(" · "), style = MaterialTheme.typography.bodyMedium, maxLines = 4,
        overflow = TextOverflow.Ellipsis)
}

@Composable
private fun GeoFiles(model: ClientModel) {
    val ip = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) {
        it?.let { uri -> model.importGeo(uri, false) }
    }
    val site = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) {
        it?.let { uri -> model.importGeo(uri, true) }
    }
    Panel {
        SectionLabel(stringResource(R.string.route_databases))
        Note(stringResource(R.string.route_geo_help))
        listOf(false, true).forEach { isSite ->
            val ready = if (isSite) model.geoSiteReady else model.geoIpReady
            val label = if (isSite) "GeoSite" else "GeoIP"
            OutlinedButton(
                onClick = { (if (isSite) site else ip).launch(arrayOf("*/*")) },
                enabled = !model.busy, modifier = Modifier.fillMaxWidth().testTag("route-import-$label"),
            ) {
                Symbol(Glyph.Import, Modifier.size(18.dp))
                Spacer(Modifier.width(8.dp))
                Text(stringResource(if (ready) R.string.route_replace_geo else R.string.route_import_geo, label))
            }
        }
    }
}

private fun String.values() = split(',', '，', '\n').map { it.trim() }.filter(String::isNotEmpty).distinct()

@Composable
private fun RouteField(
    label: Int, tag: String, value: String, enabled: Boolean = true, onChange: (String) -> Unit,
) {
    val draft = LocalDraft.current
    val focus = remember { FocusRequester() }
    LaunchedEffect(draft, tag) {
        if (enabled && draft?.focusedField == tag && !draft.discard.value && draft.picking.value == null) {
            focus.requestFocus()
        }
    }
    OutlinedTextField(
        value = value, onValueChange = { if (it.length <= 16384) onChange(it) },
        enabled = enabled, shape = RoundedCornerShape(14.dp), maxLines = 4,
        label = { Text(stringResource(label)) },
        modifier = Modifier.fillMaxWidth().testTag("route-$tag").focusRequester(focus)
            .onFocusChanged { if (it.isFocused && tag != "search") draft?.focusedField = tag },
    )
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun Options(
    tag: String, choices: Map<String, Int>, selected: String, onSelect: (String) -> Unit,
) {
    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        choices.forEach { (key, title) ->
            FilterChip(
                selected = key == selected, onClick = { onSelect(key) },
                modifier = Modifier.testTag("route-$tag-$key"),
                label = { Text(stringResource(title)) },
            )
        }
    }
}

// Keep invalid and partial text exactly as typed. Drafts are never placed in
// a saved-instance Bundle, serialized with a profile or passed to the service.
internal class RuleDraft(val profileId: String, val initial: DeviceRule) {
    val apps = mutableStateOf(initial.apps.joinToString(", "))
    val hosts = mutableStateOf(initial.hosts.joinToString(", "))
    val networks = mutableStateOf(initial.networks.joinToString(", "))
    val ports = mutableStateOf(initial.ports.joinToString(", "))
    val geoIps = mutableStateOf(initial.geoIps.joinToString(", "))
    val geoSites = mutableStateOf(initial.geoSites.joinToString(", "))
    val protocol = mutableStateOf(initial.protocol)
    val action = mutableStateOf(initial.action)
    val targets = mutableStateOf(initial.targets.joinToString(", "))
    val picking = mutableStateOf<String?>(null)
    val submitted = mutableStateOf<List<DeviceRule>?>(null)
    val failed = mutableStateOf(false)
    val discard = mutableStateOf(false)
    val list = androidx.compose.foundation.lazy.LazyListState()
    var focusedField: String? = null

    val dirty get() = apps.value != initial.apps.joinToString(", ") ||
        hosts.value != initial.hosts.joinToString(", ") || networks.value != initial.networks.joinToString(", ") ||
        ports.value != initial.ports.joinToString(", ") || geoIps.value != initial.geoIps.joinToString(", ") ||
        geoSites.value != initial.geoSites.joinToString(", ") || protocol.value != initial.protocol ||
        action.value != initial.action || targets.value != initial.targets.joinToString(", ")
}

private val LocalDraft = staticCompositionLocalOf<RuleDraft?> { null }

@Composable
private fun RuleEditor(model: ClientModel, draft: RuleDraft, close: () -> Unit) {
    val initial = draft.initial
    val rules = model.rules
    val index = rules.indexOfFirst { it.id == initial.id }
    var apps by draft.apps
    var hosts by draft.hosts
    var networks by draft.networks
    var ports by draft.ports
    var geoIps by draft.geoIps
    var geoSites by draft.geoSites
    var protocol by draft.protocol
    var action by draft.action
    var targets by draft.targets
    var picking by draft.picking
    var submitted by draft.submitted
    var failed by draft.failed
    var discard by draft.discard
    val rule = initial.copy(
        apps = apps.values(), hosts = hosts.values(), networks = networks.values(), protocol = protocol,
        ports = ports.values().map { it.toIntOrNull() ?: 0 }, geoIps = geoIps.values(), geoSites = geoSites.values(),
        action = action, targets = targets.values(),
    )
    var confirmed by remember(rule.catchAll(), action) { mutableStateOf(false) }
    val next = rules.toMutableList().apply {
        if (index >= 0) this[index] = rule
        else {
            val last = indexOfFirst { it.enabled && it.catchAll() }
            add(if (last < 0) size else last, rule)
        }
    }
    val invalid = when {
        rule.ports.any { it !in 1..65535 } -> R.string.route_invalid_port
        listOf(rule.apps, rule.hosts, rule.networks, rule.ports, rule.geoIps, rule.geoSites, rule.targets)
            .any { it.size > MAX_VALUES } -> R.string.route_many
        !supportsOwner && rule.apps.isNotEmpty() -> R.string.route_old_android
        !next.reachable() -> R.string.route_shadowed
        rule.geoIps.isNotEmpty() && !model.geoIpReady || rule.geoSites.isNotEmpty() && !model.geoSiteReady ->
            R.string.route_missing_geo
        action in setOf("egress", "proxy") && rule.targets.size != 1 -> R.string.route_one_target
        action == "group" && rule.targets.isEmpty() -> R.string.route_group_target
        else -> null
    }
    val allowed = invalid == null && (!rule.catchAll() || confirmed)
    val saving = submitted != null || model.busy
    LaunchedEffect(submitted, model.busy, rules) {
        val requested = submitted ?: return@LaunchedEffect
        if (!model.busy) {
            if (rules == requested) close() else {
                failed = true
                submitted = null
            }
        }
    }

    val dismiss = {
        if (!saving) {
            if (draft.dirty) discard = true else close()
        }
    }
    Dialog(onDismissRequest = dismiss, properties = DialogProperties(usePlatformDefaultWidth = false)) {
        Surface(
            Modifier.padding(12.dp).imePadding().widthIn(max = 640.dp).fillMaxWidth().fillMaxHeight(.94f),
            shape = RoundedCornerShape(24.dp), color = MaterialTheme.colorScheme.background,
        ) {
            Column {
                Row(Modifier.fillMaxWidth().padding(start = 16.dp, end = 6.dp, top = 6.dp),
                    verticalAlignment = Alignment.CenterVertically) {
                    SectionLabel(stringResource(if (index < 0) R.string.route_add else R.string.route_edit))
                    Spacer(Modifier.weight(1f))
                    RouteIcon(Glyph.Close, android.R.string.cancel, "route-cancel", !saving, dismiss)
                }
                LazyColumn(
                    modifier = Modifier.weight(1f).testTag("route-editor"),
                    state = draft.list,
                    contentPadding = PaddingValues(12.dp), verticalArrangement = pageSpacing,
                ) {
                    item {
                        Panel {
                            SectionLabel(stringResource(R.string.route_action))
                            Options("action", actions, action) { choice ->
                                if (action != choice) {
                                    action = choice
                                    targets = ""
                                }
                            }
                            if (action !in setOf("direct", "reject")) {
                                RouteField(when (action) {
                                    "egress" -> R.string.route_egress_id
                                    "proxy" -> R.string.route_node_id
                                    else -> R.string.route_node_ids
                                }, "targets", targets) { targets = it }
                                val options = if (action == "egress") model.routeEgresses else model.routeNodes
                                if (options.isNotEmpty()) {
                                    TextButton({ picking = action }, Modifier.testTag("route-pick-targets")) {
                                        Text(stringResource(R.string.route_pick_targets))
                                    }
                                }
                                Note(stringResource(if (action == "egress") R.string.route_automatic else R.string.route_ordinary))
                            }
                        }
                    }
                    item {
                        Panel {
                            SectionLabel(stringResource(R.string.route_match))
                            Note(stringResource(R.string.route_match_hint))
                            Options("protocol", protocols, protocol) { protocol = it }
                            RouteField(R.string.route_packages, "apps", apps, supportsOwner || apps.isNotBlank()) { apps = it }
                            if (supportsOwner) {
                                TextButton({ picking = "apps" }, Modifier.testTag("route-pick-apps")) {
                                    Text(stringResource(R.string.route_pick_apps))
                                }
                            }
                            Note(stringResource(if (supportsOwner) R.string.route_app_help else R.string.route_old_android))
                        }
                    }
                    item {
                        Panel {
                            SectionLabel(stringResource(R.string.route_destination))
                            RouteField(R.string.route_domains, "hosts", hosts) { hosts = it }
                            Note(stringResource(R.string.route_domain_help))
                            RouteField(R.string.route_ip, "networks", networks) { networks = it }
                            RouteField(R.string.route_ports, "ports", ports) { ports = it }
                            RouteField(R.string.route_geo_ips, "geoips", geoIps) { geoIps = it }
                            RouteField(R.string.route_geo_sites, "geosites", geoSites) { geoSites = it }
                        }
                    }
                    if (rule.catchAll()) item {
                        Row(Modifier.fillMaxWidth().testTag("route-confirm-all")
                            .toggleable(confirmed, role = Role.Checkbox) { confirmed = it }.padding(12.dp),
                            horizontalArrangement = Arrangement.spacedBy(12.dp),
                            verticalAlignment = Alignment.CenterVertically) {
                            Checkbox(confirmed, onCheckedChange = null)
                            Text(stringResource(R.string.route_confirm_all))
                        }
                    }
                }
                Column(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 10.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    when {
                        invalid != null -> Note(stringResource(invalid), error = true)
                        failed -> Note(stringResource(R.string.route_invalid), error = true)
                        rule.catchAll() && !confirmed -> Note(stringResource(R.string.route_check_all))
                    }
                    Button(
                        onClick = {
                            submitted = next
                            model.saveRules(next)
                        },
                        enabled = allowed && !saving && next != rules,
                        modifier = Modifier.fillMaxWidth().testTag("route-save"),
                    ) { Text(stringResource(R.string.route_save)) }
                }
            }
        }
        if (discard) AlertDialog(
            onDismissRequest = { discard = false },
            title = { Text(stringResource(R.string.review_discard_title)) },
            confirmButton = {
                TextButton(close, Modifier.testTag("discard-rule")) { Text(stringResource(R.string.review_discard)) }
            },
            dismissButton = {
                TextButton({ discard = false }, Modifier.testTag("keep-rule")) {
                    Text(stringResource(R.string.review_keep))
                }
            },
        )
        picking?.let { kind ->
            val isApps = kind == "apps"
            if (isApps) LaunchedEffect(Unit) { model.loadApps() }
            val options = when (kind) {
                "apps" -> model.apps
                "egress" -> model.routeEgresses.map { AppInfo(it, it) }
                else -> model.routeNodes.map { AppInfo(it, it) }
            }
            RulePicker(options, isApps, isApps || kind == "group",
                if (isApps) rule.apps else rule.targets, dismiss = { picking = null }) { selected ->
                val entered = selected.joinToString(", ")
                if (isApps) apps = entered else targets = entered
                picking = null
            }
        }
    }
}

@Composable
private fun RulePicker(
    options: List<AppInfo>, apps: Boolean, multiple: Boolean,
    initial: List<String>, dismiss: () -> Unit, apply: (List<String>) -> Unit,
) {
    var query by remember { mutableStateOf("") }
    var chosen by remember { mutableStateOf(initial) }
    val visible = remember(options, query) {
        val choices = options + initial.filter { id -> options.none { it.id == id } }.map { AppInfo(it, it) }
        choices.filter { it.name.contains(query, true) || it.id.contains(query, true) }
    }
    AlertDialog(
        onDismissRequest = dismiss,
        title = { Text(stringResource(if (apps) R.string.route_pick_apps else R.string.route_pick_targets)) },
        text = {
            Column {
                RouteField(R.string.route_search, "search", query) { query = it }
                LazyColumn(Modifier.heightIn(max = 330.dp)) {
                    if (visible.isEmpty()) item { Text(stringResource(R.string.route_no_matches), Modifier.padding(12.dp)) }
                    items(visible, key = { it.id }) { item ->
                        val checked = item.id in chosen
                        Row(
                            Modifier.fillMaxWidth().heightIn(min = 52.dp)
                                .toggleable(checked, enabled = !multiple || checked || chosen.size < MAX_VALUES,
                                    role = if (multiple) Role.Checkbox else Role.RadioButton) {
                                    if (!multiple) apply(listOf(item.id))
                                    else chosen = if (it) chosen + item.id else chosen - item.id
                                }.padding(vertical = 6.dp),
                            verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp),
                        ) {
                            if (multiple) Checkbox(checked, onCheckedChange = null) else RadioButton(checked, onClick = null)
                            Column(Modifier.weight(1f)) {
                                Text(item.name, style = MaterialTheme.typography.bodyMedium)
                                if (item.name != item.id) Note(item.id)
                            }
                        }
                    }
                }
            }
        },
        confirmButton = {
            if (multiple) TextButton({ apply(chosen) }) { Text(stringResource(android.R.string.ok)) }
        },
        dismissButton = { TextButton(dismiss) { Text(stringResource(android.R.string.cancel)) } },
    )
}
