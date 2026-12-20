package org.pathchord.android

import android.view.KeyEvent
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.assertIsFocused
import androidx.compose.ui.test.performKeyInput
import androidx.compose.ui.test.performSemanticsAction
import androidx.compose.ui.test.pressKey
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsOff
import androidx.compose.ui.test.isFocused
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.test.performTextReplacement
import androidx.lifecycle.ViewModelProvider
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assume.assumeTrue
import androidx.compose.ui.test.performScrollTo
import org.junit.Assert.assertTrue
import org.junit.Assert.assertFalse
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test

class ClientUiTest {
    @get:Rule val ui = createAndroidComposeRule<MainActivity>()

    @Test fun profileEditorSwitchesViewsWithoutActivatingVpn() {
        ui.onNodeWithTag("shortcut-Profile").performScrollTo().performClick()
        ui.waitUntil(10_000) { ui.onAllNodes(hasTestTag("profile-edit")).fetchSemanticsNodes().isNotEmpty() }
        ui.onNodeWithTag("profile-edit").performScrollTo().performClick()
        ui.waitUntil(10_000) { ui.onAllNodes(hasTestTag("editor-yaml")).fetchSemanticsNodes().isNotEmpty() }
        ui.onNodeWithTag("editor-yaml").performClick()
        ui.onNodeWithText(ui.activity.getString(R.string.editor_form)).assertIsDisplayed()
        ui.onNodeWithText(ui.activity.getString(R.string.editor_review)).performClick()
        ui.onNodeWithText(ui.activity.getString(R.string.editor_save)).assertIsNotEnabled()
    }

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
            val detail = ui.onAllNodes(hasTestTag("routes-list-detail")).fetchSemanticsNodes().isNotEmpty()
            ui.onNodeWithTag(if (tag != "route-add" && detail) "routes-list-detail" else "routes-list")
                .performScrollToNode(hasTestTag(tag))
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

    @Test fun applyingAppScopeReviewsTheImportedProfileAndCancelKeepsRunningVpn() {
        val app = ui.activity.applicationContext
        assumeTrue(android.net.VpnService.prepare(app) == null)
        val model = ui.runOnIdle { ViewModelProvider(ui.activity)[ClientModel::class.java] }
        val initial = ProfileSelection(ProfileStore.DEFAULT_ID)
        val file = java.io.File.createTempFile("candidate", ".yaml", app.cacheDir)
        try {
            file.writeBytes(ProfileStore(app).read(initial.id))
            ui.waitUntil(10_000) { model.routesReady && !model.busy }
            IngressVpnService.start(app, initial)
            ui.waitUntil(30_000) { model.active == initial && NativeBridge.running() }
            ui.runOnIdle { model.importProfile(android.net.Uri.fromFile(file)) }
            ui.waitUntil(10_000) {
                model.candidate?.id != initial.id && model.routesReady && !model.busy
            }
            val imported = checkNotNull(model.candidate)
            ui.onNodeWithTag("SETTINGS").performClick()
            ui.onNodeWithTag("APPS").performScrollTo().performClick()
            ui.waitUntil(10_000) {
                !model.busy && ui.onAllNodes(hasTestTag("DENY")).fetchSemanticsNodes().isNotEmpty()
            }
            ui.onNodeWithTag("DENY").performScrollTo().performClick()
            ui.onNodeWithTag("activate").performScrollTo().performClick()
            ui.waitUntil(10_000) { model.review != null }
            val review = checkNotNull(model.review)
            assertEquals(initial, review.previous?.selection)
            assertEquals(imported.id, review.selection.id)
            assertEquals(CaptureMode.DENY, review.selection.mode)
            ui.onNodeWithTag("cancel-activation").performClick()
            ui.runOnIdle {
                assertEquals(initial, IngressVpnService.activeSelection)
                assertEquals(imported.id, model.candidate?.id)
                assertTrue(NativeBridge.running())
            }
        } finally {
            file.delete()
            IngressVpnService.stop(app)
            ui.waitUntil(30_000) { IngressVpnService.owner == null }
        }
    }

    @OptIn(androidx.compose.ui.test.ExperimentalTestApi::class)
    @Test fun focusedVpnButtonSurvivesStartStopAndHandsFailureToRepair() {
        val app = ui.activity.applicationContext
        assumeTrue(android.net.VpnService.prepare(app) == null)
        val model = ui.runOnIdle { ViewModelProvider(ui.activity)[ClientModel::class.java] }
        val plan = ProfileSelection(ProfileStore.DEFAULT_ID, CaptureMode.ALLOW, setOf("com.android.shell"))
        ui.waitUntil(10_000) { !model.busy && model.routesReady }
        ui.runOnIdle { model.candidate = plan }
        ui.waitUntil(10_000) { model.routesReady }
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val wasInTouchMode = ui.runOnIdle { ui.activity.window.decorView.isInTouchMode }
        try {
            // Compose buttons need keyboard mode before the first focus request.
            if (wasInTouchMode) instrumentation.sendKeyDownUpSync(KeyEvent.KEYCODE_TAB)
            ui.onNodeWithTag("activate").performSemanticsAction(SemanticsActions.RequestFocus)
                .assertIsFocused().performKeyInput { pressKey(Key.Enter) }
            ui.waitUntil(30_000) { model.active == plan }
            ui.onNodeWithTag("stop").assertIsFocused().performKeyInput { pressKey(Key.Enter) }
            ui.waitUntil(30_000) { model.status == IngressVpnService.Status.STOPPED }
            ui.onNodeWithTag("activate").assertIsFocused()
            ui.activityRule.scenario.recreate()
            ui.waitUntil(10_000) {
                ui.onAllNodes(hasTestTag("activate") and isFocused()).fetchSemanticsNodes().isNotEmpty()
            }
            ui.onNodeWithTag("activate").assertIsFocused()
            ui.runOnIdle { model.candidate = plan.copy(packages = setOf("invalid.pathchord.missing")) }
            ui.onNodeWithTag("activate").performKeyInput { pressKey(Key.Enter) }
            ui.waitUntil(30_000) { model.activationError?.reason == "package_removed" }
            ui.onNodeWithTag("activation-error").assertIsDisplayed()
            ui.onNodeWithTag("repair").assertIsFocused().performKeyInput { pressKey(Key.Enter) }
            ui.waitUntil(10_000) { ui.onAllNodes(hasTestTag("ALLOW")).fetchSemanticsNodes().isNotEmpty() }
            ui.onNodeWithTag("ALLOW").assertIsFocused()
            ui.runOnIdle { assertFalse(model.consumeFailure(checkNotNull(model.activationError))) }
        } finally {
            instrumentation.setInTouchMode(wasInTouchMode)
            if (IngressVpnService.owner != null) IngressVpnService.stop(app)
            ui.waitUntil(30_000) { IngressVpnService.owner == null }
        }
    }

    @Test fun changedSelectionDuringConsentReopensReviewAndCanBeCancelled() {
        val model = ui.runOnIdle { ViewModelProvider(ui.activity)[ClientModel::class.java] }
        ui.waitUntil(10_000) { model.routesReady && !model.busy }
        val profile = checkNotNull(model.candidate)
        val original = ActivationPlan(null, profile, ProfileStore(ui.activity).routeSettings(profile.id))
        val changed = profile.copy(mode = CaptureMode.ALLOW, packages = setOf("com.example.pending"))
        var launched = false
        ui.runOnIdle {
            model.candidate = changed
            model.recheck(original) { launched = true }
        }
        ui.waitUntil(10_000) { model.review != null }
        assertEquals(changed, model.review?.selection)
        ui.onNodeWithTag("cancel-activation").performClick()
        ui.runOnIdle {
            assertEquals(changed, model.candidate)
            assertFalse(launched)
            assertFalse(NativeBridge.running())
        }
    }

    @Test fun unfinishedRuleSurvivesRecreationAndRequiresDiscard() {
        val model = ui.runOnIdle { ViewModelProvider(ui.activity)[ClientModel::class.java] }
        ui.onNodeWithTag("ROUTES").performClick()
        ui.waitUntil(10_000) { model.routesReady && !model.busy }
        val before = model.rules
        ui.onNodeWithTag("routes-list").performScrollToNode(hasTestTag("route-add"))
        ui.onNodeWithTag("route-add").performClick()
        ui.onNodeWithTag("route-editor").performScrollToNode(hasTestTag("route-ports"))
        ui.onNodeWithTag("route-ports").performTextInput("443,")
        ui.activityRule.scenario.recreate()
        ui.onNodeWithTag("route-cancel").performClick()
        ui.onNodeWithTag("keep-rule").performClick()
        ui.onNodeWithTag("route-editor").performScrollToNode(hasTestTag("route-ports"))
        ui.onNodeWithText("443,").assertIsDisplayed()
        ui.onNodeWithTag("route-cancel").performClick()
        ui.onNodeWithTag("discard-rule").performClick()
        ui.onNodeWithTag("route-editor").assertDoesNotExist()
        assertEquals(before, model.rules)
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
            val detail = ui.onAllNodes(hasTestTag("data-screen-detail")).fetchSemanticsNodes().isNotEmpty()
            ui.onNodeWithTag(if (tag == "save-network" && detail) "data-screen-detail" else "data-screen")
                .performScrollToNode(hasTestTag(tag))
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
        ui.onNodeWithTag("SETTINGS").performClick()
        ui.onNodeWithTag("PROFILES").performClick()
        ui.onNodeWithTag("import").assertIsDisplayed()
        ui.onNodeWithTag("NODES").performClick()
        ui.onNodeWithText(ui.activity.getString(R.string.start_to_manage)).assertIsDisplayed()
        ui.onNodeWithTag("SETTINGS").performClick()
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
