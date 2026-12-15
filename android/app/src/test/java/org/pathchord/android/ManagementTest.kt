package org.pathchord.android

import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class ManagementTest {
    @Test fun tabsRequestOnlyTheStatisticsTheyDisplay() {
        val calls = mutableListOf<String>()
        for (tab in listOf(Page.OVERVIEW, Page.PROFILES, Page.NODES, Page.ROUTES, Page.APPS, Page.DATA)) {
            tab.readStatistics(
                snapshot = { calls.add("$tab snapshot"); null },
                usage = { calls.add("$tab usage"); null },
            )
        }
        assertEquals(listOf("OVERVIEW snapshot", "NODES snapshot", "ROUTES snapshot", "DATA usage"), calls)
    }

    @Test fun snapshotKeepsOnlyDisplayFieldsIncludingLargeCounters() {
        val sample = Snapshot.decode("""
            {
              "ok": true, "generation": 92, "sentBytes": 42949672960, "receivedBytes": 3,
              "readyPaths": 2, "sessions": 1, "streams": 4,
              "subscriptions": [{"id":"source","state":"ready","enabled":true,"count":1,
                "token":"private-fixture"}],
              "nodes": [{"id":"relay","protocol":"http","state":"ready","eligible":true,
                "selected":true,"rttMs":null,"engine":"private-fixture"}],
              "connections": [{"id":"1","target":"example.invalid","protocol":"tcp","state":"open",
                "sentBytes":41,"receivedBytes":42}]
            }
        """.trimIndent())
        assertEquals(42949672960L, sample.sent)
        assertEquals(92L, sample.generation)
        assertTrue(sample.nodes.single().selected)
        assertNull(sample.nodes.single().rttMs)
        assertEquals("example.invalid", sample.connections.single().target)
        assertEquals("source", sample.subscriptions.single().id)
        assertFalse(sample.toString().contains("private-fixture"))
    }

    @Test fun failedSnapshotDoesNotReturnStaleOrEmptyStatistics() {
        assertThrows(IllegalArgumentException::class.java) {
            Snapshot.decode("""{"ok":false,"error":"UNAVAILABLE"}""")
        }
    }

    @Test fun requestsRetainDisplayedGenerationAndUseDistinctMutationIds() {
        val select = JSONObject(request(Action.SELECT, 33, "node-1"))
        val refresh = JSONObject(request(Action.REFRESH, 34, "source"))
        val probe = JSONObject(request(Action.PROBE, 35))
        assertEquals("select", select.getString("op"))
        assertEquals("node-1", select.getString("id"))
        assertEquals(33L, select.getLong("generation"))
        assertEquals(34L, refresh.getLong("generation"))
        assertNotEquals(select.getString("requestId"), refresh.getString("requestId"))
        assertFalse(probe.has("id"))
        assertThrows(IllegalArgumentException::class.java) { request(Action.SELECT, 35) }
    }
}
