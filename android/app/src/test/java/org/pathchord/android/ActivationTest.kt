package org.pathchord.android

import org.junit.Assert.*
import org.junit.Test

class ActivationTest {
    private val local = ProfileSelection(ProfileStore.DEFAULT_ID)
    private val running = AppliedPolicy(local, RouteSettings())
    private val sample = Snapshot(1L, 0L, 0L, 0L, 0L, 0L, emptyList(), emptyList(), emptyList())

    @Test fun navigationGroupsBothSelectorsUnderSettings() {
        assertEquals(listOf(Page.OVERVIEW, Page.NODES, Page.ROUTES, Page.DATA, Page.SETTINGS), destinations)
        assertEquals(Page.SETTINGS, Page.PROFILES.destination)
        assertEquals(Page.SETTINGS, Page.APPS.destination)
    }

    @Test fun staleConsentCannotSwitchTheSelectionRevisionOrRunningPolicy() {
        val next = ProfileSelection("imported", CaptureMode.ALLOW, setOf("one"))
        val plan = ActivationPlan(running, next, RouteSettings(revision = "v2"))
        assertTrue(plan.stillCurrent(running, next, "v2"))
        assertFalse(plan.stillCurrent(running, next.copy(packages = setOf("two")), "v2"))
        assertFalse(plan.stillCurrent(running, next.copy(id = "other"), "v2"))
        assertFalse(plan.stillCurrent(running, next, "v3"))
        assertFalse(plan.stillCurrent(null, next, "v2"))
    }

    @Test fun orderedReviewIncludesMovesAndRemoval() {
        val rules = listOf(DeviceRule(action = "direct"), DeviceRule())
        assertEquals(listOf(0, 1), changedRulePositions(rules, rules.reversed()))
        assertEquals(listOf(1), changedRulePositions(rules, rules.take(1)))
        assertTrue(changedRulePositions(rules, rules).isEmpty())
    }

    @Test fun captureDoesNotImplyRemoteAvailability() {
        val mixed = AppliedPolicy(ProfileSelection("mixed"), RouteSettings(), listOf("exit"))
        assertEquals(TargetEvidence.DIRECT, targetEvidence(running, sample))
        assertEquals(TargetEvidence.POLICY, targetEvidence(
            running.copy(routes = RouteSettings(listOf(DeviceRule()))), sample))
        assertEquals(TargetEvidence.UNKNOWN, targetEvidence(mixed, null))
        assertEquals(TargetEvidence.NO_PATH, targetEvidence(mixed, sample))
        assertEquals(TargetEvidence.NO_PATH, targetEvidence(mixed, sample.copy(sessions = 2)))
        assertEquals(TargetEvidence.AVAILABLE, targetEvidence(mixed, sample.copy(readyPaths = 1, sessions = 1)))
    }
}
