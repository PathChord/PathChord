package org.pathchord.android

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.saveable.rememberSaveableStateHolder
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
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
import kotlinx.coroutines.flow.collectLatest
import org.pathchord.android.IngressVpnService.Status

internal enum class Page(val title: Int, val icon: Glyph) {
    OVERVIEW(R.string.overview, Glyph.Home),
    PROFILES(R.string.profiles, Glyph.Profile),
    NODES(R.string.nodes, Glyph.Nodes),
    ROUTES(R.string.routes_title, Glyph.Route),
    APPS(R.string.apps, Glyph.Apps),
    DATA(R.string.data_tab, Glyph.Data),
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
    onStart: (ProfileSelection) -> Unit,
    onStop: () -> Unit,
) {
    val snack = remember { SnackbarHostState() }
    var page by rememberSaveable { mutableStateOf(Page.OVERVIEW) }
    val pages = rememberSaveableStateHolder()
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    LaunchedEffect(model, lifecycle) {
        lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) {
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
    BackHandler(page != Page.OVERVIEW) { page = Page.OVERVIEW }
    PathChordTheme {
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
                        val expanded = page == Page.OVERVIEW && fitsDashboard(maxWidth, scale)
                        val compact = maxWidth < 320.dp * scale
                        Column(Modifier.widthIn(max = if (expanded) 1200.dp else 760.dp).fillMaxSize()) {
                            PageHeader(page, model, compact) { page = it }
                            Box(Modifier.fillMaxWidth().height(4.dp)) {
                                if (model.busy || model.status == Status.STARTING || model.status == Status.STOPPING) {
                                    LinearProgressIndicator(Modifier.padding(horizontal = 20.dp).fillMaxWidth())
                                }
                            }
                            if (model.activationError) {
                                Text(stringResource(R.string.activation_failed), color = MaterialTheme.colorScheme.error,
                                    modifier = Modifier.padding(horizontal = 20.dp, vertical = 6.dp))
                            }
                            if (page == Page.ROUTES && model.routesPending) {
                                Box(Modifier.padding(horizontal = 18.dp, vertical = 4.dp)) {
                                    Activate(model, onStart)
                                }
                            }
                            pages.SaveableStateProvider(page.name) {
                                when (page) {
                                    Page.OVERVIEW -> Overview(model, onStart, onStop, compact, expanded) { page = it }
                                    Page.PROFILES -> Profiles(model, onImport, onStart)
                                    Page.NODES -> Nodes(model, onStart)
                                    Page.APPS -> Apps(model, onStart)
                                    Page.ROUTES -> RoutesScreen(model)
                                    Page.DATA -> DataScreen(model)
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
private fun Destinations(rail: Boolean, page: Page, select: (Page) -> Unit) {
    val colors = MaterialTheme.colorScheme
    val largeLabels = LocalDensity.current.fontScale > 1.3f
    if (rail) {
        NavigationRail(containerColor = colors.surface, windowInsets = WindowInsets(0)) {
            Column(Modifier.verticalScroll(rememberScrollState()).padding(top = 8.dp)) {
                Page.entries.forEach { tab ->
                    NavigationRailItem(
                        modifier = Modifier.testTag(tab.name),
                        selected = page == tab, onClick = { select(tab) },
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
            Page.entries.forEach { tab ->
                NavigationBarItem(
                    modifier = Modifier.testTag(tab.name),
                    selected = page == tab, onClick = { select(tab) },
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
internal fun Activate(model: ClientModel, onStart: (ProfileSelection) -> Unit, highlighted: Boolean = false) {
    val plan = model.candidate
    val enabled = plan != null && !model.busy && (plan != model.active || model.routesPending) &&
        model.status != Status.STARTING && model.status != Status.STOPPING &&
        (plan.mode != CaptureMode.ALLOW || plan.packages.isNotEmpty())
    Button(
        onClick = { plan?.let(onStart) },
        modifier = Modifier.then(if (highlighted) Modifier else Modifier.fillMaxWidth())
            .heightIn(min = 50.dp).testTag("activate"),
        colors = if (highlighted) ButtonDefaults.buttonColors(Mint, Ink,
            disabledContainerColor = Mint.copy(alpha = 0.3f), disabledContentColor = Mint)
            else ButtonDefaults.buttonColors(),
        enabled = enabled,
    ) {
        Symbol(Glyph.Power, Modifier.size(19.dp), tint = LocalContentColor.current)
        Spacer(Modifier.width(9.dp))
        Text(stringResource(if (model.status == Status.ACTIVE) R.string.apply else R.string.start),
            fontWeight = FontWeight.SemiBold)
    }
}
