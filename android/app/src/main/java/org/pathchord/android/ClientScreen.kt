package org.pathchord.android

import android.view.accessibility.AccessibilityManager
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.clickable
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.saveable.rememberSaveableStateHolder
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.platform.LocalWindowInfo
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.disabled
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalResources
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.first
import org.pathchord.android.IngressVpnService.Status

internal enum class Page(val title: Int, val icon: Glyph) {
    OVERVIEW(R.string.overview, Glyph.Home),
    NODES(R.string.nodes, Glyph.Nodes),
    ROUTES(R.string.routes_title, Glyph.Route),
    DATA(R.string.data_tab, Glyph.Data),
    SETTINGS(R.string.settings, Glyph.Settings),
    PROFILES(R.string.profiles, Glyph.Profile),
    APPS(R.string.apps, Glyph.Apps);

    val destination get() = if (this == PROFILES || this == APPS) SETTINGS else this
}

internal val destinations = Page.entries.filter { it.destination == it }

// Keep each list state at the same call site across width and font-scale changes.
@Composable
internal fun AdaptiveLists(
    expanded: Boolean, tag: String,
    primary: LazyListScope.() -> Unit, detail: LazyListScope.() -> Unit,
) {
    val left = rememberLazyListState()
    val right = rememberLazyListState()
    Row(Modifier.fillMaxSize()) {
        LazyColumn(
            Modifier.weight(1f).testTag(tag), state = left, contentPadding = pageInsets,
            verticalArrangement = pageSpacing,
        ) {
            primary()
            if (!expanded) detail()
        }
        if (expanded) LazyColumn(
            Modifier.weight(1f).testTag("$tag-detail"), state = right,
            contentPadding = pageInsets, verticalArrangement = pageSpacing, content = detail,
        )
    }
}

// Reserve enough room for a 320 dp control column plus the wider chart and gutters.
internal fun fitsDashboard(contentWidth: Dp, fontScale: Float): Boolean =
    contentWidth.coerceAtMost(1200.dp) >= 840.dp * fontScale.coerceAtLeast(1f)

internal val CaptureMode.label: Int
    get() = when (this) {
        CaptureMode.ALL -> R.string.all_apps
        CaptureMode.ALLOW -> R.string.allow
        CaptureMode.DENY -> R.string.deny
    }

@Composable
internal fun ClientScreen(
    model: ClientModel,
    onImport: () -> Unit,
    onStart: (ActivationPlan) -> Unit,
    onStop: () -> Unit,
) {
    val activate: (ProfileSelection) -> Unit = { model.requestActivation(it, onStart) }
    val snack = remember { SnackbarHostState() }
    var page by rememberSaveable { mutableStateOf(Page.OVERVIEW) }
    val pages = rememberSaveableStateHolder()
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    LaunchedEffect(model, lifecycle) {
        lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) {
            snapshotFlow { page }.collectLatest { model.observe(it) }
        }
    }
    val resources = LocalResources.current
    val message = model.message
    LaunchedEffect(message, resources) {
        if (message != null) {
            snack.showSnackbar(resources.getString(message))
            model.message = null
        }
    }
    BackHandler(page != Page.OVERVIEW) {
        page = if (page.destination == page) Page.OVERVIEW else Page.SETTINGS
    }
    PathChordTheme {
        model.review?.let { plan -> ActivationReview(model, plan) { model.recheck(plan, onStart) } }
        BoxWithConstraints {
            val rail = maxWidth >= 600.dp
            Scaffold(
                snackbarHost = { SnackbarHost(snack) },
                bottomBar = { if (!rail) Destinations(false, page) { page = it } },
            ) { padding ->
                Row(Modifier.fillMaxSize().padding(padding).consumeWindowInsets(padding).imePadding()) {
                    if (rail) Destinations(true, page) { page = it }
                    BoxWithConstraints(Modifier.weight(1f).fillMaxHeight(), contentAlignment = Alignment.TopCenter) {
                        val scale = LocalDensity.current.fontScale
                        val expanded = fitsDashboard(maxWidth, scale)
                        val compact = maxWidth < 320.dp * scale
                        Column(Modifier.widthIn(max = if (expanded) 1200.dp else 760.dp).fillMaxSize()) {
                            PageHeader(page, model, compact) { page = it }
                            Box(Modifier.fillMaxWidth().height(4.dp)) {
                                if (model.busy || model.status == Status.STARTING || model.status == Status.STOPPING) {
                                    LinearProgressIndicator(Modifier.padding(horizontal = 20.dp).fillMaxWidth())
                                }
                            }
                            model.activationError?.let { failure ->
                                FailureNotice(model, failure, page) { page = it }
                            }
                            if (page == Page.ROUTES && model.routesPending) {
                                Box(Modifier.padding(horizontal = 18.dp, vertical = 4.dp)) {
                                    Activate(model, activate)
                                }
                            }
                            pages.SaveableStateProvider(page.name) {
                                when (page) {
                                    Page.OVERVIEW -> Overview(model, activate, onStop, compact, expanded) { page = it }
                                    Page.PROFILES -> Profiles(model, onImport, activate, expanded)
                                    Page.NODES -> Nodes(model, activate, expanded)
                                    Page.APPS -> Apps(model, activate, expanded)
                                    Page.ROUTES -> RoutesScreen(model, expanded)
                                    Page.DATA -> DataScreen(model, expanded)
                                    Page.SETTINGS -> Settings(model) { page = it }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun FailureNotice(model: ClientModel, failure: ActivationFailure, page: Page, select: (Page) -> Unit) {
    val removed = failure.reason == "package_removed"
    val target = if (removed) Page.APPS else Page.OVERVIEW
    val reason = when (failure.reason) {
        "package_removed" -> R.string.review_missing
        "review_changed" -> R.string.review_changed
        "denied" -> R.string.denied
        else -> R.string.review_failed
    }
    val message = stringResource(reason) + " · " + stringResource(
        if (model.active != null) R.string.active else R.string.inactive,
    )
    val repair = remember { FocusRequester() }
    val view = LocalView.current
    val hasAction = page != target
    Row(Modifier.padding(horizontal = 18.dp), verticalAlignment = Alignment.CenterVertically) {
        Text(message, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall,
            modifier = Modifier.weight(1f).testTag("activation-error").semantics {
                if (android.os.Build.VERSION.SDK_INT >= 36) liveRegion = LiveRegionMode.Assertive
            })
        if (hasAction) {
            TextButton({ select(target) }, Modifier.focusRequester(repair).testTag("repair")) {
                Text(stringResource(if (removed) R.string.repair_apps else target.title))
            }
        }
    }
    LaunchedEffect(failure) {
        // Publish the new virtual node before sending the input-focus event.
        withFrameNanos { }
        if (!model.consumeFailure(failure)) return@LaunchedEffect
        if (hasAction) repair.requestFocus()
        // On older Android versions inserting a live region can be silent.
        // Let focus settle before speaking the final outcome, once per attempt.
        if (android.os.Build.VERSION.SDK_INT < 36) {
            withFrameNanos { }
            @Suppress("DEPRECATION")
            view.announceForAccessibility(message)
        }
    }
}

@Composable
private fun Settings(model: ClientModel, select: (Page) -> Unit) {
    var syncOpen by remember { mutableStateOf(false) }
    if (syncOpen && model.status==Status.ACTIVE) SyncDialog { syncOpen=false }
    LaunchedEffect(model.status) { if (model.status!=Status.ACTIVE) syncOpen=false }
    val selected = model.profiles.firstOrNull { it.id == model.candidate?.id }
    LazyColumn(contentPadding = pageInsets, verticalArrangement = pageSpacing) {
        item {
            OutlinedButton(onClick={syncOpen=true},enabled=model.status==Status.ACTIVE,modifier=Modifier.testTag("sync")) {
                Text(stringResource(R.string.sync_title))
            }
        }
        item { SectionLabel(stringResource(R.string.review_candidate)) }
        items(2) { index ->
            val page = if (index == 0) Page.PROFILES else Page.APPS
            Panel(Modifier.testTag(page.name).clickable { select(page) }) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    Symbol(page.icon)
                    Column(Modifier.weight(1f)) {
                        Text(stringResource(page.title), style = MaterialTheme.typography.titleMedium)
                        Text(if (page == Page.PROFILES) selected?.let { profileName(it) } ?: "—"
                            else model.candidate?.scopeSummary() ?: "—",
                            color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    Symbol(Glyph.Chevron)
                }
            }
        }
    }
}

@Composable
private fun Destinations(rail: Boolean, page: Page, select: (Page) -> Unit) {
    val colors = MaterialTheme.colorScheme
    val largeLabels = LocalDensity.current.fontScale > 1.3f
    if (rail) {
        NavigationRail(containerColor = colors.surface, windowInsets = WindowInsets(0)) {
            Column(Modifier.verticalScroll(rememberScrollState()).padding(top = 8.dp)) {
                destinations.forEach { tab ->
                    NavigationRailItem(
                        modifier = Modifier.testTag(tab.name),
                        selected = page.destination == tab, onClick = { select(tab) },
                        icon = { Symbol(tab.icon, tint = LocalContentColor.current) },
                        label = { Text(stringResource(tab.title)) },
                        colors = NavigationRailItemDefaults.colors(
                            indicatorColor = colors.primaryContainer, selectedIconColor = colors.onPrimaryContainer,
                        ),
                    )
                }
            }
        }
    } else {
        NavigationBar(containerColor = colors.surface, tonalElevation = 0.dp) {
            destinations.forEach { tab ->
                NavigationBarItem(
                    modifier = Modifier.testTag(tab.name),
                    selected = page.destination == tab, onClick = { select(tab) },
                    icon = { Symbol(tab.icon, tint = LocalContentColor.current) },
                    label = { Text(stringResource(tab.title), maxLines = if (largeLabels) 2 else 1,
                        textAlign = androidx.compose.ui.text.style.TextAlign.Center, overflow = TextOverflow.Ellipsis) },
                    colors = NavigationBarItemDefaults.colors(
                        indicatorColor = colors.primaryContainer,
                        selectedIconColor = colors.onPrimaryContainer,
                        selectedTextColor = colors.primary,
                    ),
                )
            }
        }
    }
}

@Composable
private fun PageHeader(page: Page, model: ClientModel, compact: Boolean, select: (Page) -> Unit) {
    Row(
        Modifier.fillMaxWidth().padding(horizontal = 20.dp).heightIn(min = 64.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        if (page == Page.OVERVIEW) {
            Image(painterResource(R.drawable.chord_mark), contentDescription = null,
                modifier = Modifier.size(34.dp).background(Teal, CircleShape).padding(3.dp))
            Spacer(Modifier.width(9.dp))
        }
        if (page.destination != page) {
            val label = stringResource(R.string.settings)
            IconButton({ select(Page.SETTINGS) }, Modifier.semantics { contentDescription = label }) {
                Symbol(Glyph.Back)
            }
        }
        Text(
            if (page == Page.OVERVIEW) "PathChord" else stringResource(page.title),
            Modifier.weight(1f).semantics { heading() },
            style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold,
            maxLines = 1, overflow = TextOverflow.Ellipsis,
        )
        val mode = model.settings?.policy?.mode
        if (page == Page.OVERVIEW && mode != null) {
            val description = stringResource(R.string.mode_requested, stringResource(mode.label))
            val shortcut = Modifier.testTag("network-mode").semantics { contentDescription = description }
            if (compact) {
                IconButton(onClick = { select(Page.DATA) }, modifier = shortcut) { Symbol(Glyph.Swap) }
            } else {
                TextButton(onClick = { select(Page.DATA) }, modifier = shortcut,
                    contentPadding = PaddingValues(horizontal = 6.dp)) {
                    Symbol(Glyph.Swap, Modifier.size(17.dp))
                    Spacer(Modifier.width(6.dp))
                    Text(stringResource(mode.label), style = MaterialTheme.typography.labelLarge)
                }
            }
        } else if (!compact && page != Page.OVERVIEW && model.status == Status.ACTIVE) {
            TextButton(onClick = { select(Page.OVERVIEW) }) {
                Text(stringResource(if (model.network) R.string.online else R.string.offline))
            }
        }
    }
}

internal val Teal = androidx.compose.ui.graphics.Color(0xFF006B60)

@Composable
internal fun Activate(
    model: ClientModel, onStart: (ProfileSelection) -> Unit, onStop: (() -> Unit)? = null,
) {
    val plan = model.candidate
    val highlighted = onStop != null
    val changing = model.status == Status.STARTING || model.status == Status.STOPPING
    val stop = highlighted && (model.status == Status.ACTIVE || changing)
    val enabled = if (stop) model.status != Status.STOPPING else {
        plan != null && !model.busy && model.routesReady && (plan != model.active || model.routesPending) &&
            !changing && (plan.mode != CaptureMode.ALLOW || plan.packages.isNotEmpty())
    }
    // Use one focus node for the whole VPN lifecycle. A transient busy state
    // must not remove the focused button and restart traversal at the rail.
    val requester = remember { FocusRequester() }
    val window = LocalWindowInfo.current
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    val context = LocalContext.current
    var focused by remember { mutableStateOf(false) }
    LaunchedEffect(Unit) {
        if (highlighted && model.restoreVpnFocus) {
            snapshotFlow { window.isWindowFocused }.first { it }
            withFrameNanos { }
            // TalkBack restores its own window focus after a font-scale reflow.
            // Wait for that initial traversal before moving input focus to the
            // saved action. Never interfere with ordinary button transitions.
            if (context.getSystemService(AccessibilityManager::class.java)?.isTouchExplorationEnabled == true) {
                delay(350)
            }
            if (window.isWindowFocused && model.restoreVpnFocus && model.activationError == null) {
                requester.requestFocus()
            }
        }
    }
    val retainFocus = highlighted && focused && !enabled
    Button(
        onClick = {
            if (enabled) {
                if (stop) onStop() else plan?.let(onStart)
            }
        },
        modifier = Modifier.then(if (highlighted) Modifier else Modifier.fillMaxWidth())
            .heightIn(min = 50.dp).testTag(if (stop) "stop" else "activate")
            .focusRequester(requester).onFocusChanged {
                if (highlighted && focused != it.isFocused) {
                    focused = it.isFocused
                    // A window losing focus is not navigation to another control.
                    if (focused || (window.isWindowFocused && lifecycle.currentState == Lifecycle.State.RESUMED)) {
                        model.restoreVpnFocus = focused
                    }
                }
            }
            .semantics { if (retainFocus) disabled() },
        colors = if (highlighted) ButtonDefaults.buttonColors(if (stop) androidx.compose.ui.graphics.Color.White else Mint,
            Ink, disabledContainerColor = Mint.copy(alpha = 0.3f), disabledContentColor = Mint)
            else ButtonDefaults.buttonColors(),
        enabled = enabled || retainFocus,
    ) {
        Symbol(Glyph.Power, Modifier.size(19.dp), tint = LocalContentColor.current)
        Spacer(Modifier.width(9.dp))
        Text(stringResource(when {
            stop -> R.string.stop
            model.status == Status.ACTIVE -> R.string.apply
            else -> R.string.start
        }), fontWeight = FontWeight.SemiBold)
    }
}
