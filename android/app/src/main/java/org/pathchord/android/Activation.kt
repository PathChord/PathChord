package org.pathchord.android

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp

/** The service publishes the policy that actually started. Saved rules may have changed since. */
internal data class AppliedPolicy(
    val selection: ProfileSelection,
    val routes: RouteSettings,
    val egresses: List<String> = emptyList(),
)

internal data class ActivationPlan(
    val previous: AppliedPolicy?,
    val selection: ProfileSelection,
    val routes: RouteSettings,
) {
    fun stillCurrent(active: AppliedPolicy?, candidate: ProfileSelection?, revision: String?) =
        previous == active && selection == candidate && routes.revision == revision
}

internal fun changedRulePositions(previous: List<DeviceRule>, next: List<DeviceRule>) =
    (0 until maxOf(previous.size, next.size)).filter { previous.getOrNull(it) != next.getOrNull(it) }

@Composable
private fun ProfileSelection.description(model: ClientModel): String {
    val profile = model.profiles.firstOrNull { it.id == id }
    val name = profile?.let { profileName(it) } ?: id
    return if (model.profiles.count { it.name == profile?.name } > 1) "$name · ${id.take(8)}" else name
}

@Composable
internal fun ProfileSelection.scopeSummary() = if (mode == CaptureMode.ALL) stringResource(mode.label)
    else stringResource(R.string.capture_count, stringResource(mode.label), packages.size)

@Composable
private fun DeviceRule?.summary(): String {
    if (this == null) return "—"
    val actionText = stringResource(actions.getValue(action))
    val state = if (enabled) "" else " · " + stringResource(R.string.library_disabled)
    return actionText + targets.joinToString(", ", if (targets.isEmpty()) "" else " · ") + state
}

@Composable
internal fun ActivationReview(model: ClientModel, plan: ActivationPlan, accept: () -> Unit) {
    val previous = plan.previous
    val before = previous?.selection
    val after = plan.selection
    val oldRules = previous?.routes?.rules.orEmpty()
    val newRules = plan.routes.rules
    val changes = changedRulePositions(oldRules, newRules)
    AlertDialog(
        onDismissRequest = { if (!model.busy) model.review = null },
        title = { Text(stringResource(R.string.review_title)) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()).testTag("review-changes"),
                verticalArrangement = Arrangement.spacedBy(8.dp)) {
                SectionLabel(stringResource(R.string.profile))
                Text("${before?.description(model) ?: stringResource(R.string.inactive)} → ${after.description(model)}")
                SectionLabel(stringResource(R.string.capture))
                Text("${before?.scopeSummary() ?: "—"} → ${after.scopeSummary()}")
                if (before?.packages != after.packages && (before?.packages.orEmpty() + after.packages).isNotEmpty()) {
                    Text(stringResource(R.string.review_packages,
                        (after.packages - before?.packages.orEmpty()).size,
                        (before?.packages.orEmpty() - after.packages).size))
                }
                SectionLabel(stringResource(R.string.routes_title))
                if (changes.isEmpty()) Text(stringResource(R.string.review_unchanged))
                changes.forEach { position ->
                    val old = oldRules.getOrNull(position)
                    val new = newRules.getOrNull(position)
                    Text("${position + 1}. ${old.summary()} → ${new.summary()}")
                    if (new != null) RuleSummary(new)
                }
                if (previous?.routes?.ip.orEmpty() != plan.routes.ip ||
                    previous?.routes?.site.orEmpty() != plan.routes.site) Text(stringResource(R.string.review_geo))
                if (previous != null) Text(stringResource(R.string.capture_note), color = MaterialTheme.colorScheme.error)
            }
        },
        confirmButton = {
            Button(accept, enabled = !model.busy, modifier = Modifier.testTag("confirm-activation")) {
                Text(stringResource(if (previous != null) R.string.apply else R.string.start))
            }
        },
        dismissButton = {
            TextButton({ model.review = null }, Modifier.testTag("cancel-activation"), enabled = !model.busy) {
                Text(stringResource(android.R.string.cancel))
            }
        },
    )
}
