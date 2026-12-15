package org.pathchord.android

import androidx.compose.ui.unit.dp
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DashboardLayoutTest {
    @Test fun widthAfterNavigationAndFontScaleDetermineTheLayout() {
        assertFalse(fitsDashboard(360.dp, 1f))
        assertFalse(fitsDashboard(720.dp, 1f))
        assertFalse(fitsDashboard(839.dp, .85f))
        assertTrue(fitsDashboard(840.dp, 1f))
        assertTrue(fitsDashboard(1200.dp, 1.25f))
        assertFalse(fitsDashboard(1200.dp, 1.5f))
        assertFalse(fitsDashboard(1800.dp, 2f))
    }
}
