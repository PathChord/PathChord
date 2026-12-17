package org.pathchord.android

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.scale
import androidx.compose.ui.graphics.vector.PathParser
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp

private val light = lightColorScheme(
    primary = Color(0xFF006C5E), onPrimary = Color.White,
    primaryContainer = Color(0xFFCBF5E8), onPrimaryContainer = Color(0xFF005547),
    secondary = Color(0xFF465F70), onSecondary = Color.White,
    secondaryContainer = Color(0xFFE0EAF7), onSecondaryContainer = Color(0xFF274D78),
    tertiary = Color(0xFF3D61AA), tertiaryContainer = Color(0xFFE3EBFF),
    onTertiaryContainer = Color(0xFF243D77),
    background = Color(0xFFF2F6F6), onBackground = Color(0xFF132C32),
    surface = Color.White, onSurface = Color(0xFF132C32),
    surfaceContainer = Color(0xFFEAF1F1), surfaceContainerLow = Color(0xFFF7FAFA),
    surfaceContainerHigh = Color(0xFFE3EDEC), surfaceContainerHighest = Color(0xFFDBE6E6),
    surfaceVariant = Color(0xFFE9F0EF), onSurfaceVariant = Color(0xFF52696D),
    outline = Color(0xFF718688), outlineVariant = Color(0xFFDCE6E6),
    inverseSurface = Color(0xFF16353A), inverseOnSurface = Color.White,
)

private val dark = darkColorScheme(
    primary = Color(0xFF7EE6CA), onPrimary = Color(0xFF00382F),
    primaryContainer = Color(0xFF104C45), onPrimaryContainer = Color(0xFFA0F5DF),
    secondary = Color(0xFFB5CADA), onSecondary = Color(0xFF143349),
    secondaryContainer = Color(0xFF243E52), onSecondaryContainer = Color(0xFFD2E5FF),
    tertiary = Color(0xFFADC7FF), tertiaryContainer = Color(0xFF293F66),
    onTertiaryContainer = Color(0xFFD9E6FF),
    background = Color(0xFF0A1519), onBackground = Color(0xFFE4F2F2),
    surface = Color(0xFF142429), onSurface = Color(0xFFE4F2F2),
    surfaceContainer = Color(0xFF22363C), surfaceContainerLow = Color(0xFF192C32),
    surfaceContainerHigh = Color(0xFF283D43), surfaceContainerHighest = Color(0xFF33474B),
    surfaceVariant = Color(0xFF203439), onSurfaceVariant = Color(0xFFAABFC2),
    outline = Color(0xFF859C9F), outlineVariant = Color(0xFF30464A),
    inverseSurface = Color(0xFFD1EBE9), inverseOnSurface = Color(0xFF102D32),
)

@Composable
internal fun PathChordTheme(content: @Composable () -> Unit) {
    MaterialTheme(colorScheme = if (isSystemInDarkTheme()) dark else light, content = content)
}

internal val pageInsets = PaddingValues(start = 18.dp, top = 6.dp, end = 18.dp, bottom = 24.dp)
internal val pageSpacing = Arrangement.spacedBy(14.dp)

@Composable
internal fun Panel(modifier: Modifier = Modifier, content: @Composable ColumnScope.() -> Unit) {
    Surface(modifier.fillMaxWidth(), shape = RoundedCornerShape(20.dp)) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp), content = content)
    }
}

@Composable
internal fun SectionLabel(text: String) {
    Text(text, Modifier.semantics { heading() }, style = MaterialTheme.typography.titleMedium,
        fontWeight = FontWeight.SemiBold)
}

@Composable
internal fun profileName(profile: ProfileInfo): String =
    if (profile.id == ProfileStore.DEFAULT_ID) stringResource(R.string.built_in) else profile.name

internal enum class Glyph(val path: String) {
    Home("M3 10L12 3L21 10V19Q21 21 19 21H15V14H9V21H5Q3 21 3 19Z"),
    Back("M20 12H4M11 5L4 12L11 19"),
    Settings("M3 6H7M12 6H21M3 18H12M17 18H21M7 6A2.5 2.5 0 1 1 12 6A2.5 2.5 0 1 1 7 6M12 18A2.5 2.5 0 1 1 17 18A2.5 2.5 0 1 1 12 18"),
    Profile("M6 2.5H14L19.5 8V19.5Q19.5 21.5 17.5 21.5H6Q4 21.5 4 19.5V4.5Q4 2.5 6 2.5ZM14 3V8H19M8 12H15M8 16H13"),
    Nodes("M8 5.5A2.5 2.5 0 1 1 3 5.5A2.5 2.5 0 1 1 8 5.5M8 18.5A2.5 2.5 0 1 1 3 18.5A2.5 2.5 0 1 1 8 18.5M21 12A2.5 2.5 0 1 1 16 12A2.5 2.5 0 1 1 21 12M8 6.5L16 11M8 17.5L16 13M5.5 8V16"),
    Apps("M4 3H9Q10 3 10 4V9Q10 10 9 10H4Q3 10 3 9V4Q3 3 4 3ZM15 3H20Q21 3 21 4V9Q21 10 20 10H15Q14 10 14 9V4Q14 3 15 3ZM4 14H9Q10 14 10 15V20Q10 21 9 21H4Q3 21 3 20V15Q3 14 4 14ZM15 14H20Q21 14 21 15V20Q21 21 20 21H15Q14 21 14 20V15Q14 14 15 14Z"),
    Route("M5 21V15Q5 11 9 11H15Q19 11 19 7V3M15 7L19 3L23 7M5 15V3M1 7L5 3L9 7"),
    Data("M3 20V13M9 20V5M15 20V10M21 20V3"),
    Plus("M5 12H19M12 5V19"),
    Search("M17 10A7 7 0 1 1 3 10A7 7 0 1 1 17 10M15 15L21 21"),
    Check("M4 12L9.5 17.5L20 6.5"),
    Close("M5 5L19 19M19 5L5 19"),
    Chevron("M9 5L16 12L9 19"),
    Copy("M9 8H21V21H9ZM15 5V3H3V15H5"),
    Import("M12 3V15M7 10L12 15L17 10M4 15V20H20V15"),
    Pulse("M2 12H6L10 4L14 20L18 12H22"),
    Refresh("M20 10A8 8 0 1 0 19 16M20 4V10H14"),
    Info("M21 12A9 9 0 1 1 3 12A9 9 0 1 1 21 12M12 11V16M12 7.6V7.8"),
    Globe("M21 12A9 9 0 1 1 3 12A9 9 0 1 1 21 12M3 12H21M12 3Q4 12 12 21Q20 12 12 3"),
    Key("M12 9A5 5 0 1 1 2 9A5 5 0 1 1 12 9M10.5 12.5L20 22M17 19L20 16M14 16L16 14"),
    Wifi("M2 8Q12 0 22 8M5 12Q12 6 19 12M8 16Q12 12 16 16M12 19V19.5"),
    Swap("M3 8H21L16 3M21 16H3L8 21"),
    Bolt("M14 2L4 14H11L10 22L20 10H13Z"),
    Layers("M2 8L12 3L22 8L12 13ZM3 13L12 17.5L21 13M3 17L12 21.5L21 17"),
    Up("M12 20V4M5 11L12 4L19 11"),
    Down("M12 4V20M5 13L12 20L19 13"),
    Power("M12 2V11M6.5 5A9 9 0 1 0 17.5 5"),
}

@Composable
internal fun Symbol(icon: Glyph, modifier: Modifier = Modifier, tint: Color = MaterialTheme.colorScheme.primary) {
    val path = remember(icon) { PathParser().parsePathString(icon.path).toPath() }
    Canvas(modifier.size(24.dp)) {
        scale(size.width / 24f, size.height / 24f, pivot = Offset.Zero) {
            drawPath(path, tint, style = Stroke(1.85f, cap = StrokeCap.Round, join = StrokeJoin.Round))
        }
    }
}
