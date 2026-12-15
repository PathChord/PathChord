package org.pathchord.android

import org.junit.Assert.*
import org.junit.Test

class TrafficHistoryTest {
    @Test fun usesElapsedTimeAndEmitsZeroWhenCountersStandStill() {
        val history = TrafficHistory(500, 100, 400).sample(2000, 3100, 1900)
        assertEquals(Rate(2000, 2000, 1000), history.rates.single())
        assertEquals(Rate(3000, 0, 0), history.sample(3000, 3100, 1900).rates.last())
    }

    @Test fun resetsOnCounterRollbackAndGapsAndBoundsHistory() {
        var history = TrafficHistory(0, 0, 0)
        for (i in 1L..90L) history = history.sample(i * 1200, i, i)
        assertEquals(26, history.rates.size)
        assertTrue(history.sample(108001, 89, 100).rates.isEmpty())
        assertTrue(history.sample(112000, 100, 100).rates.isEmpty())
        assertTrue(history.sample(108000, 100, 100).rates.isEmpty())
    }
}
