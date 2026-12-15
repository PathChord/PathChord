package org.pathchord.android

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsOff
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.test.performTextReplacement
import androidx.lifecycle.ViewModelProvider
import org.junit.Assume.assumeTrue
import androidx.compose.ui.test.performScrollTo
import org.junit.Assert.assertTrue
import org.junit.Assert.assertFalse
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test

class ClientUiTest {
    @get:Rule val ui = createAndroidComposeRule<MainActivity>()

    @Test fun overviewKeepsControlsBesideTrafficOnlyWhenBothColumnsFit() {
        val metrics = ui.activity.resources.displayMetrics
        val width = metrics.widthPixels / metrics.density
        val scale = ui.activity.resources.configuration.fontScale
        val activity = ui.onNodeWithTag("activity-list")
        if (width >= 960 && scale <= 1f) {
            activity.assertIsDisplayed()
            val controls = ui.onNodeWithTag("overview-list").assertIsDisplayed().fetchSemanticsNode().boundsInRoot
            val traffic = activity.fetchSemanticsNode().boundsInRoot
            assertTrue(controls.right <= traffic.left || traffic.right <= controls.left)
            ui.onNodeWithText(ui.activity.getString(R.string.traffic)).assertIsDisplayed()
            ui.onNodeWithTag("activate").assertIsDisplayed()
        } else if (width < 840) {
            activity.assertDoesNotExist()
            ui.onNodeWithTag("overview-list").assertIsDisplayed()
        }
    }

    @Test fun overviewShortcutsAndCancelResetPreserveSettings() {
        val store = NetworkStore(ui.activity.noBackupFilesDir)
        val original = store.read()
        ui.onNodeWithTag("shortcut-Profile").performScrollTo().performClick()
        ui.onNodeWithTag("import").assertIsDisplayed()
        ui.onNodeWithTag("OVERVIEW").performClick()
        ui.onNodeWithTag("shortcut-Apps").performScrollTo().performClick()
        ui.waitUntil(10_000) {
            ui.onAllNodes(hasTestTag("ALL")).fetchSemanticsNodes().isNotEmpty()
        }
        ui.onNodeWithTag("OVERVIEW").performClick()
        ui.onNodeWithTag("network-mode").performClick()
        ui.onNodeWithTag("reset-metered").performScrollTo().performClick()
        ui.onNodeWithTag("confirm-reset").assertIsDisplayed()
        ui.onNodeWithText(ui.activity.getString(android.R.string.cancel)).performClick()
        ui.onNodeWithTag("confirm-reset").assertDoesNotExist()
        assertEquals(original, store.read())
        assertFalse(NativeBridge.running())
    }

    @Test fun ruleEditsAreOrderedPersistedAndNeverStartTheVpn() {
        val store = ProfileStore(ui.activity)
        val model = ui.runOnIdle { ViewModelProvider(ui.activity)[ClientModel::class.java] }
        assertFalse(NativeBridge.running())
        ui.onNodeWithTag("ROUTES").performClick()
        ui.waitUntil(10_000) { model.routesReady && !model.busy && model.candidate != null }
        val profile = checkNotNull(model.candidate).id
        // Never modify existing user rules if this runs outside the clean CI emulator.
        assumeTrue(store.routes(profile).isEmpty() && model.rules.isEmpty())
        fun click(tag: String) {
            ui.onNodeWithTag("routes-list").performScrollToNode(hasTestTag(tag))
            ui.onNodeWithTag(tag).performScrollTo().performClick()
        }
        fun editor(tag: String) {
            ui.onNodeWithTag("route-editor").performScrollToNode(hasTestTag(tag))
            ui.onNodeWithTag(tag).performScrollTo()
        }
        fun persisted(condition: (List<DeviceRule>) -> Boolean) {
            ui.waitUntil(10_000) { !model.busy && condition(model.rules) }
            ui.waitForIdle()
            assertTrue(condition(store.routes(profile)))
            assertFalse(NativeBridge.running())
        }
        try {
            click("route-add")
            ui.onNodeWithTag("route-save").assertIsNotEnabled()
            editor("route-action-direct")
            ui.onNodeWithTag("route-action-direct").performClick()
            editor("route-ports")
            ui.onNodeWithTag("route-ports").performTextInput("65536")
            ui.onNodeWithTag("route-save").assertIsNotEnabled()
            ui.onNodeWithTag("route-ports").performTextReplacement("443")
            ui.onNodeWithTag("route-save").assertIsEnabled().performClick()
            persisted { it.size == 1 && it.single().action == "direct" && it.single().ports == listOf(443) }
            click("route-enable-0")
            persisted { it.singleOrNull()?.enabled == false }
            click("route-edit-0")
            editor("route-action-reject")
            ui.onNodeWithTag("route-action-reject").performClick()
            ui.onNodeWithTag("route-save").performClick()
            persisted { it.singleOrNull()?.action == "reject" && !it.single().enabled }

            click("route-add")
            editor("route-protocol-udp")
            ui.onNodeWithTag("route-protocol-udp").performClick()
            ui.onNodeWithTag("route-save").performClick()
            persisted { it.size == 2 && it.last().protocol == "udp" }
            click("route-up-1")
            persisted { it.size == 2 && it.first().protocol == "udp" && it.last().ports == listOf(443) }
            for (index in 1 downTo 0) {
                click("route-delete-$index")
                ui.onNodeWithTag("route-confirm-delete").performClick()
                persisted { it.size == index }
            }
        } finally {
            if (store.routes(profile).isNotEmpty()) store.saveRules(profile, emptyList())
        }
    }

    @Test fun optionalModeRequiresExplicitConsentAndDoesNotPersistTheDraft() {
        val store = NetworkStore(ui.activity.noBackupFilesDir)
        val original = store.read().policy
        val choice = if (original.mode == NetworkMode.HOT) NetworkMode.COLD else NetworkMode.HOT
        ui.onNodeWithTag("DATA").performClick()
        ui.waitUntil(10_000) {
            ui.onAllNodes(hasTestTag("data-screen")).fetchSemanticsNodes().isNotEmpty()
        }
        fun reveal(tag: String) {
            ui.onNodeWithTag("data-screen").performScrollToNode(hasTestTag(tag))
        }
        reveal("mode-${choice.wire}")
        ui.onNodeWithTag("mode-${choice.wire}").performClick()
        reveal("save-network")
        ui.onNodeWithTag("save-network").assertIsNotEnabled()
        reveal("cellular-consent")
        ui.onNodeWithTag("cellular-consent").assertIsOff().performClick()
        reveal("save-network")
        ui.onNodeWithTag("save-network").assertIsEnabled()
        assertEquals(original, store.read().policy)
        assertFalse(NativeBridge.running())
    }

    @Test fun configurationDraftSurvivesRotationWithoutActivatingCapture() {
        ui.onNodeWithTag("OVERVIEW").assertIsDisplayed()
        ui.onNodeWithTag("PROFILES").performClick()
        ui.onNodeWithTag("import").assertIsDisplayed()
        ui.onNodeWithTag("NODES").performClick()
        ui.onNodeWithText(ui.activity.getString(R.string.start_to_manage)).assertIsDisplayed()
        ui.onNodeWithTag("APPS").performClick()
        ui.waitUntil(10_000) {
            ui.onAllNodes(androidx.compose.ui.test.hasTestTag("ALLOW")).fetchSemanticsNodes().isNotEmpty()
        }
        // A previous VPN run may have left a valid allowlist selected.
        ui.onNodeWithTag("ALL").performClick()
        ui.onNodeWithTag("ALLOW").performClick()
        ui.onNodeWithTag("activate").assertIsNotEnabled()
        ui.onNodeWithTag("package-search").performScrollTo().performTextInput("com.example.test")
        ui.activityRule.scenario.recreate()
        ui.onNodeWithText("com.example.test").performScrollTo().assertIsDisplayed()
        ui.onNodeWithTag("activate").assertIsNotEnabled()
        assertFalse(NativeBridge.running())
    }
}
