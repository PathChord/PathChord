package org.pathchord.android

import android.text.format.Formatter
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.*
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import org.pathchord.android.IngressVpnService.Status

internal val Mint = Color(0xFF91F5D6)
internal val Ink = Color(0xFF083537)

@Composable
internal fun Overview(
    model: ClientModel,
    onStart: (ProfileSelection) -> Unit,
    onStop: () -> Unit,
    compact: Boolean,
    expanded: Boolean,
    navigate: (Page) -> Unit,
) {
    val live = model.status == Status.ACTIVE
    val selection = if (live) model.active else model.candidate
    val sample = model.snapshot.takeIf { live }
    val profile = model.profiles.firstOrNull { it.id == selection?.id }
    val rates = model.traffic?.rates.orEmpty()

    if (expanded) {
        // Long connection lists scroll independently of the VPN controls.
        Row(
            Modifier.fillMaxSize().padding(horizontal = 20.dp).testTag("dashboard"),
            horizontalArrangement = Arrangement.spacedBy(20.dp),
        ) {
            val insets = PaddingValues(top = 6.dp, bottom = 24.dp)
            val gap = Arrangement.spacedBy(18.dp)
            LazyColumn(
                Modifier.weight(0.42f).testTag("overview-list"),
                contentPadding = insets, verticalArrangement = gap,
            ) {
                item("status") { StatusCard(model, selection, onStart, onStop, expanded = true) }
                item("selection") { SelectionPanel(selection, profile, compact, navigate) }
                item("topology") { Topology(sample, expanded = true) }
            }
            LazyColumn(
                Modifier.weight(0.58f).testTag("activity-list"),
                contentPadding = insets, verticalArrangement = gap,
            ) {
                item("traffic") { TrafficPanel(live, sample, rates, expanded = true) }
                connections(sample, live, expanded = true)
            }
        }
        return
    }

    LazyColumn(
        modifier = Modifier.testTag("overview-list"),
        contentPadding = pageInsets, verticalArrangement = pageSpacing,
    ) {
        item("status") { StatusCard(model, selection, onStart, onStop) }
        if (live) item("traffic") { TrafficPanel(true, sample, rates) }
        item("selection") { SelectionPanel(selection, profile, compact, navigate) }
        if (!live) item("traffic") { TrafficPanel(false, null, emptyList()) }
        if (sample != null) {
            item("topology") { Topology(sample) }
            connections(sample, live, expanded = false)
        }
    }
}

@Composable
private fun SelectionPanel(
    selection: ProfileSelection?, profile: ProfileInfo?, compact: Boolean, navigate: (Page) -> Unit,
) {
    Surface(shape = RoundedCornerShape(20.dp)) {
        Column {
            Shortcut(Glyph.Profile, compact, stringResource(R.string.profile),
                profile?.let { profileName(it) } ?: "—") { navigate(Page.PROFILES) }
            HorizontalDivider(Modifier.padding(start = 68.dp, end = 16.dp), thickness = 0.5.dp)
            val scope = selection?.scopeSummary()
            Shortcut(Glyph.Apps, compact, stringResource(R.string.apps_short), scope ?: "—") { navigate(Page.APPS) }
        }
    }
}

@Composable
private fun Topology(sample: Snapshot?, expanded: Boolean = false) {
    Panel {
        if (expanded) SectionLabel(stringResource(R.string.topology_title))
        Row(Modifier.fillMaxWidth()) {
            listOf(
                R.string.path_count to sample?.readyPaths,
                R.string.session_count to sample?.sessions,
                R.string.stream_count to sample?.streams,
            ).forEach { (label, count) ->
                Column(Modifier.weight(1f), horizontalAlignment = Alignment.CenterHorizontally) {
                    Text(count?.toString() ?: "—", style = MaterialTheme.typography.titleLarge,
                        fontWeight = FontWeight.Bold)
                    Text(stringResource(label), style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        }
    }
}

private fun LazyListScope.connections(sample: Snapshot?, live: Boolean, expanded: Boolean) {
    item("connections") { SectionLabel(stringResource(R.string.connections)) }
    if (sample?.connections.isNullOrEmpty()) item("empty-connections") {
        val message = when {
            !live -> R.string.idle_connections
            sample == null -> R.string.no_snapshot
            else -> R.string.no_connections
        }
        if (expanded) {
            Panel {
                Row(
                    Modifier.heightIn(min = 52.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    Symbol(Glyph.Nodes)
                    Text(stringResource(message), color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        } else Text(stringResource(message), color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
    items(sample?.connections.orEmpty(), key = { "connection-${it.id}" }) { flow ->
        val context = LocalContext.current
        Panel {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(flow.target, Modifier.weight(1f), style = MaterialTheme.typography.titleSmall,
                    maxLines = 2, overflow = TextOverflow.Ellipsis)
                Text(flow.protocol.uppercase(), color = MaterialTheme.colorScheme.primary,
                    style = MaterialTheme.typography.labelMedium)
            }
            Text(stringResource(R.string.connection_totals,
                Formatter.formatShortFileSize(context, flow.sent),
                Formatter.formatShortFileSize(context, flow.received)),
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

@Composable
private fun Shortcut(icon: Glyph, compact: Boolean, label: String, value: String, onClick: () -> Unit) {
    val colors = MaterialTheme.colorScheme
    Row(
        Modifier.fillMaxWidth().testTag("shortcut-$icon").clickable(onClick = onClick).heightIn(min = 64.dp)
            .padding(horizontal = 16.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        val first = icon == Glyph.Profile
        Box(Modifier.size(38.dp).background(if (first) colors.primaryContainer else colors.tertiaryContainer,
            RoundedCornerShape(12.dp)), contentAlignment = Alignment.Center) {
            Symbol(icon, Modifier.size(20.dp), if (first) colors.primary else colors.tertiary)
        }
        if (compact) {
            Column(Modifier.weight(1f)) {
                Text(label, style = MaterialTheme.typography.titleSmall)
                Text(value, style = MaterialTheme.typography.bodyMedium, color = colors.onSurfaceVariant)
            }
        } else {
            Text(label, style = MaterialTheme.typography.titleSmall)
            Text(value, Modifier.weight(1f), maxLines = 2, overflow = TextOverflow.Ellipsis,
                textAlign = androidx.compose.ui.text.style.TextAlign.End,
                style = MaterialTheme.typography.bodyMedium, color = colors.onSurfaceVariant)
        }
        Symbol(Glyph.Chevron, Modifier.size(16.dp), colors.onSurfaceVariant)
    }
}

@Composable
private fun StatusCard(
    model: ClientModel, selection: ProfileSelection?,
    onStart: (ProfileSelection) -> Unit, onStop: () -> Unit, expanded: Boolean = false,
) {
    val live = model.status == Status.ACTIVE
    val status = when (model.status) {
        Status.STOPPED -> R.string.inactive
        Status.ACTIVE -> R.string.active
        Status.STARTING -> R.string.starting
        Status.STOPPING -> R.string.stopping
        Status.DENIED -> R.string.denied
        Status.FAILED -> R.string.inactive
    }
    val hint = when {
        model.status == Status.FAILED -> R.string.failed
        live && !model.network -> R.string.no_network
        selection?.mode == CaptureMode.ALLOW && selection.packages.isEmpty() -> R.string.access_hint
        live && model.applied?.directOnly == true -> R.string.profile_notice
        live -> R.string.review_live
        selection?.id == ProfileStore.DEFAULT_ID && model.routesReady &&
            model.rules.none { it.enabled && it.action != "direct" } -> R.string.profile_notice
        else -> R.string.start_hint
    }
    Surface(
        modifier = Modifier.fillMaxWidth(), shape = RoundedCornerShape(26.dp),
        color = Ink, contentColor = Color.White,
    ) {
        Box(Modifier.background(Brush.linearGradient(listOf(Color(0xFF102F39), Color(0xFF07575A))))) {
            Chords(Modifier.matchParentSize(), live)
            Column(Modifier.padding(if (expanded) 28.dp else 22.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    val dot = when {
                        live && model.network -> Mint
                        live || model.status in listOf(Status.DENIED, Status.FAILED) -> Color(0xFFFFC689)
                        else -> Color(0xFFB1C8CC)
                    }
                    Box(Modifier.size(16.dp).background(dot.copy(alpha = 0.17f), CircleShape),
                        contentAlignment = Alignment.Center) {
                        Box(Modifier.size(8.dp).background(dot, CircleShape))
                    }
                    Spacer(Modifier.width(8.dp))
                    Text(stringResource(status),
                        Modifier.testTag("status").semantics { liveRegion = LiveRegionMode.Polite },
                        style = if (expanded) MaterialTheme.typography.headlineMedium else MaterialTheme.typography.headlineSmall,
                        fontWeight = FontWeight.Bold)
                }
                Spacer(Modifier.height(8.dp))
                Text(stringResource(hint), Modifier.fillMaxWidth(0.7f), color = Color(0xFFD1E6E5),
                    style = MaterialTheme.typography.bodyMedium)
                if (live) {
                    Spacer(Modifier.height(10.dp))
                    RouteEvidence(model.applied, model.snapshot)
                }
                Spacer(Modifier.height(if (expanded) 30.dp else 18.dp))
                if (live || model.status == Status.STARTING || model.status == Status.STOPPING) {
                    FilledTonalButton(
                        onClick = onStop, enabled = model.status != Status.STOPPING,
                        modifier = Modifier.heightIn(min = 50.dp).testTag("stop"),
                        colors = ButtonDefaults.filledTonalButtonColors(containerColor = Color.White, contentColor = Ink),
                    ) {
                        Symbol(Glyph.Power, Modifier.size(19.dp), Ink)
                        Spacer(Modifier.width(9.dp))
                        Text(stringResource(R.string.stop), fontWeight = FontWeight.SemiBold)
                    }
                } else Activate(model, onStart, highlighted = true)
            }
        }
    }
}

// A static family of curves so the status illustration never schedules idle frames.
@Composable
private fun Chords(modifier: Modifier, active: Boolean) {
    Canvas(modifier) {
        val w = size.width
        val h = size.height
        val center = Offset(w * .83f, h * .42f)
        val glow = if (active) Mint else Color(0xFF6BCED2)
        drawCircle(Brush.radialGradient(listOf(glow.copy(.24f), Color.Transparent), center, h * .68f),
            radius = h * .68f, center = center)
        for (i in 0..24) {
            val f = i / 24f
            val line = Path().apply {
                moveTo(w * .13f, h * (1.15f - f * .16f))
                cubicTo(w * .56f, h * (1.14f - f * .7f), w * .58f, h * (.33f + f * .91f),
                    w * .83f, h * (.42f + f * .41f))
                cubicTo(w * .93f, h * (.46f + f * .2f), w * .98f, h * (1.02f - f * .88f), w * 1.12f, h * (.54f - f * .3f))
            }
            drawPath(line, Brush.horizontalGradient(listOf(Color.Transparent, glow.copy(.09f), Mint.copy(.64f))),
                style = Stroke(if (i == 0) 1.5.dp.toPx() else .75.dp.toPx()))
        }
        drawLine(glow.copy(.22f), center, Offset(center.x, h), 1.dp.toPx())
        for (r in listOf(34, 23, 13)) drawCircle(glow.copy(.38f), r.dp.toPx(), center, style = Stroke(.75.dp.toPx()))
        drawCircle(Mint.copy(.24f), 11.dp.toPx(), center)
        drawCircle(Mint, 5.dp.toPx(), center)
    }
}

@Composable
private fun TrafficPanel(live: Boolean, sample: Snapshot?, rates: List<Rate>, expanded: Boolean = false) {
    val context = LocalContext.current
    val colors = MaterialTheme.colorScheme
    val recent = rates.lastOrNull()
    val graphHeight = if (expanded) 158.dp else 78.dp
    Panel {
        Row(verticalAlignment = Alignment.CenterVertically) {
            SectionLabel(stringResource(R.string.traffic))
            Spacer(Modifier.weight(1f))
            if (live) {
                val peak = rates.maxOfOrNull { maxOf(it.upload, it.download) }
                val label = if (expanded && peak != null && peak > 0) {
                    val speed = stringResource(R.string.live_rate, Formatter.formatShortFileSize(context, peak))
                    stringResource(R.string.rate_peak, speed)
                } else stringResource(R.string.rate_window)
                Text(label, style = MaterialTheme.typography.labelSmall, color = colors.onSurfaceVariant)
            }
        }
        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            for (up in listOf(true, false)) {
                val tint = if (up) colors.tertiary else colors.primary
                val speed = if (up) recent?.upload else recent?.download
                Column(Modifier.weight(1f)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Symbol(if (up) Glyph.Up else Glyph.Down, Modifier.size(16.dp), tint)
                        Spacer(Modifier.width(4.dp))
                        Text(stringResource(if (up) R.string.upload else R.string.download), color = tint,
                            style = MaterialTheme.typography.labelLarge)
                    }
                    Text(speed?.let { stringResource(R.string.live_rate, Formatter.formatShortFileSize(context, it)) }
                        ?: "—", fontWeight = FontWeight.Bold,
                        style = if (expanded) MaterialTheme.typography.headlineSmall else MaterialTheme.typography.titleLarge)
                }
            }
        }
        val empty = when {
            !live -> R.string.idle_graph
            sample == null || recent == null -> R.string.no_snapshot
            rates.all { it.upload == 0L && it.download == 0L } -> R.string.no_activity
            else -> null
        }
        if (empty != null) {
            Row(
                Modifier.fillMaxWidth().heightIn(min = if (expanded) graphHeight else 0.dp)
                    .background(colors.surfaceContainerLow, RoundedCornerShape(14.dp)).padding(14.dp),
                horizontalArrangement = if (expanded) Arrangement.Center else Arrangement.Start,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Symbol(Glyph.Pulse, Modifier.size(if (expanded) 26.dp else 20.dp), colors.onSurfaceVariant)
                Spacer(Modifier.width(10.dp))
                Text(stringResource(empty), color = colors.onSurfaceVariant,
                    style = if (expanded) MaterialTheme.typography.bodyMedium else MaterialTheme.typography.bodySmall)
            }
        } else {
            Canvas(Modifier.fillMaxWidth().height(graphHeight).padding(3.dp).testTag("rate-chart")) {
                val maximum = rates.maxOf { maxOf(it.upload, it.download) }.toFloat()
                val end = rates.last().time
                for (i in 0..2) {
                    val y = size.height * i / 2f
                    drawLine(colors.outlineVariant, Offset(0f, y), Offset(size.width, y), 1.dp.toPx())
                }
                fun trace(color: Color, value: (Rate) -> Long) {
                    val path = Path()
                    rates.forEachIndexed { index, point ->
                        val x = size.width * (1 - (end - point.time).toFloat() / CHART_WINDOW_MS)
                        val y = size.height * (1 - value(point) / maximum)
                        if (index == 0) path.moveTo(x, y) else path.lineTo(x, y)
                        if (point == rates.last()) drawCircle(color, 3.dp.toPx(), Offset(x, y))
                    }
                    drawPath(path, color, style = Stroke(2.dp.toPx(), cap = StrokeCap.Round, join = StrokeJoin.Round))
                    val firstX = size.width * (1 - (end - rates.first().time).toFloat() / CHART_WINDOW_MS)
                    path.lineTo(size.width, size.height)
                    path.lineTo(firstX, size.height)
                    path.close()
                    drawPath(path, Brush.verticalGradient(listOf(color.copy(alpha = .15f), Color.Transparent)))
                }
                trace(colors.tertiary) { it.upload }
                trace(colors.primary) { it.download }
            }
        }
        if (expanded || sample != null) {
            HorizontalDivider()
            Text(stringResource(R.string.payload_bytes),
                style = if (expanded) MaterialTheme.typography.labelLarge else MaterialTheme.typography.labelMedium,
                color = colors.onSurfaceVariant)
            Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                for ((label, bytes) in listOf(R.string.sent to sample?.sent, R.string.received to sample?.received)) {
                    val total = bytes?.let { Formatter.formatShortFileSize(context, it) } ?: "—"
                    Text(stringResource(label) + "  " + total,
                        Modifier.weight(1f),
                        style = if (expanded) MaterialTheme.typography.bodyMedium else MaterialTheme.typography.bodySmall)
                }
            }
        }
    }
}

// Only the built-in profile with no enabled non-direct overrides is known to be direct-only.
internal val AppliedPolicy.directOnly get() = selection.id == ProfileStore.DEFAULT_ID &&
    routes.rules.none { it.enabled && it.action != "direct" }

internal enum class TargetEvidence { UNKNOWN, DIRECT, NO_PATH, AVAILABLE, POLICY }

internal fun targetEvidence(policy: AppliedPolicy?, snapshot: Snapshot?): TargetEvidence = when {
    policy == null -> TargetEvidence.UNKNOWN
    policy.directOnly -> TargetEvidence.DIRECT
    snapshot == null -> TargetEvidence.UNKNOWN
    snapshot.readyPaths > 0 && snapshot.sessions > 0 -> TargetEvidence.AVAILABLE
    policy.egresses.isNotEmpty() -> TargetEvidence.NO_PATH
    else -> TargetEvidence.POLICY
}

@Composable
private fun RouteEvidence(policy: AppliedPolicy?, sample: Snapshot?) {
    val evidence = targetEvidence(policy, sample)
    Column(Modifier.testTag("route-evidence"), verticalArrangement = Arrangement.spacedBy(4.dp)) {
        val text = when (evidence) {
            TargetEvidence.UNKNOWN -> stringResource(R.string.review_unknown)
            TargetEvidence.DIRECT -> stringResource(R.string.review_direct)
            TargetEvidence.AVAILABLE -> stringResource(R.string.review_paths,
                checkNotNull(sample).readyPaths, sample.sessions)
            TargetEvidence.NO_PATH -> stringResource(R.string.review_no_path)
            TargetEvidence.POLICY -> stringResource(R.string.review_policy)
        }
        Text(text, style = MaterialTheme.typography.labelLarge,
            color = if (evidence == TargetEvidence.NO_PATH) Color(0xFFFFC689) else Mint)
        if (policy != null && !policy.directOnly && sample != null) {
            val proxies = sample.nodes.filter { it.protocol != null && it.protocol != "direct" }
            if (proxies.isNotEmpty()) Text(stringResource(R.string.review_proxies,
                proxies.count { it.eligible }, proxies.size), style = MaterialTheme.typography.bodyMedium)
            Text(stringResource(R.string.review_flow_unknown), style = MaterialTheme.typography.bodySmall,
                color = Color(0xFFD1E6E5))
        }
    }
}
