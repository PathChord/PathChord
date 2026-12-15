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
