package org.pathchord.android

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.test.performScrollTo
import org.junit.Assert.assertFalse
import org.junit.Rule
import org.junit.Test

class ClientUiTest {
    @get:Rule val ui = createAndroidComposeRule<MainActivity>()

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
        ui.onNodeWithTag("ALLOW").performClick()
        ui.onNodeWithTag("activate").assertIsNotEnabled()
        ui.onNodeWithTag("package-search").performScrollTo().performTextInput("com.example.test")
        ui.activityRule.scenario.recreate()
        ui.onNodeWithText("com.example.test").performScrollTo().assertIsDisplayed()
        ui.onNodeWithTag("activate").assertIsNotEnabled()
        assertFalse(NativeBridge.running())
    }
}
