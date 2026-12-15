package org.pathchord.android

import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class NetworkPolicyTest {
    private val wifi = PhysicalLink("wlan0", "wifi", metered = true, roaming = false)
    private val cell = PhysicalLink("mobile", "cellular", metered = false, roaming = false)

    private fun select(
        mode: NetworkMode, previous: NetworkPlan<String>? = null,
        preferred: PhysicalLink<String>? = wifi, mobile: PhysicalLink<String>? = cell,
    ) = NetworkPlan.select(previous, NetworkSettings(
        NetworkPolicy(mode, consent = mode != NetworkMode.SYSTEM)
    ), cell, preferred, mobile)

    @Test fun defaultsNeedNoSecondaryRequestAndOptionalModesNeedConsent() {
        val initial = NetworkSettings()
        assertEquals(NetworkMode.SYSTEM, initial.policy.mode)
        assertTrue(initial.policy.suppressCopies)
        assertFalse(initial.policy.allowRoaming)
        assertFalse(initial.policy.needsCellular(false))
        val normal = select(NetworkMode.SYSTEM)
        assertEquals(cell, normal.primary!!.link)
        assertNull(normal.cellular)
        for (mode in NetworkMode.entries.drop(1)) {
            assertThrows(IllegalArgumentException::class.java) { NetworkSettings(NetworkPolicy(mode)) }
        }
        assertThrows(IllegalArgumentException::class.java) { NetworkSettings(NetworkPolicy(limit = 0)) }
    }

    @Test fun coldDoesNotRequestCellularWhenWifiIsUsableAndRetiresAfterRecovery() {
        val cold = select(NetworkMode.COLD)
        assertEquals(listOf(wifi), cold.bindings.map { it.link })
        assertFalse(cold.settings.policy.needsCellular(true))
        val fallback = select(NetworkMode.COLD, cold, preferred = null)
        assertEquals(cell, fallback.primary!!.link)
        assertEquals(fallback.primary, fallback.cellular)
        val restored = select(NetworkMode.COLD, fallback)
        assertEquals(wifi, restored.primary!!.link)
        assertNull(restored.resolve(fallback.primary.id))
        assertNull(restored.resolve(cold.primary!!.id))
    }

    @Test fun concurrentModesKeepIndependentGenerationsAndClearOnWithdrawal() {
        for (mode in listOf(NetworkMode.HOT, NetworkMode.AGGREGATE)) {
            val active = select(mode)
            assertSame(active, select(mode, active))
            assertEquals(wifi, active.primary!!.link)
            assertEquals(cell, active.cellular!!.link)
            val changed = select(mode, active, preferred = wifi.copy(metered = false))
            assertNotEquals(active.primary.id, changed.primary!!.id)
            assertEquals(active.cellular.id, changed.cellular!!.id)
            val fallback = select(mode, changed, preferred = null)
            assertEquals(active.cellular.id, fallback.primary!!.id)
            val revoked = NetworkPlan.select(active, NetworkSettings(), wifi, wifi, cell)
            assertEquals(listOf(wifi), revoked.bindings.map { it.link })
            assertNull(revoked.resolve(active.cellular.id))
        }
    }

    @Test fun roamingAndMeteringAreIndependentAndStaleHandlesCannotReturn() {
        val before = select(NetworkMode.HOT)
        val lost = select(NetworkMode.HOT, before, mobile = cell.copy(roaming = true))
        assertNull(lost.cellular)
        assertTrue(lost.primary!!.link.metered)
        val returned = select(NetworkMode.HOT, lost)
        assertNotEquals(before.cellular!!.id, returned.cellular!!.id)
        assertNull(returned.resolve(before.cellular.id))
    }

    @Test fun persistedAndNativeShapesPreserveLargeValuesAndNeverExportHandles() {
        val settings = NetworkSettings(NetworkPolicy(NetworkMode.AGGREGATE, true, true, false, 8_000_000_000),
            used = 6_000_000_000, epoch = 2)
        assertEquals(settings, NetworkSettings.decode(settings.encode().toString()))
        val plan = NetworkPlan.select(null, settings, wifi, wifi, cell)
        val json = JSONObject(plan.encode())
        assertFalse(plan.encode().contains("wlan0"))
        assertEquals("aggregate", json.getString("mode"))
        assertEquals(6_000_000_000, json.getLong("used"))
        assertEquals(8_000_000_000, json.getLong("limit"))
        assertEquals(2, json.getJSONArray("networks").length())
        assertEquals(plan.cellular!!.id, json.getLong("cellular"))
        assertEquals(plan.primary!!.id, json.getLong("primary"))
        assertTrue(json.getBoolean("allowRoaming"))
        assertFalse(json.getBoolean("suppressCopies"))
        val offline = JSONObject(NetworkPlan.select<String>(null,settings,null,null,null).encode())
        assertTrue(offline.isNull("primary"))
        assertEquals(0, offline.getJSONArray("networks").length())
    }

    @Test fun decodeUsageWithStandbyAndMeteredNumbers() {
        assertNull(Usage.decode("{}"))
        val usage = checkNotNull(Usage.decode("""
            {"mode":"hot","used":7000000000,"remaining":55,"blocked":false,"reason":null,
             "egresses":{"exit":"standby"},"networks":[
              {"id":44,"kind":"cellular","roaming":false,"metered":true,"sent":45,"received":10}]}
        """.trimIndent()))
        assertEquals("standby", usage.egresses["exit"])
        assertEquals(7_000_000_000L, usage.used)
        assertEquals(55L, usage.remaining)
        assertTrue(usage.networks.single().metered)
        assertEquals(45L, usage.networks.single().sent)
        assertEquals(10L, usage.networks.single().received)
    }
}
