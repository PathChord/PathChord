package org.pathchord.android

import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import java.util.UUID
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Test

class NetworkHostTest {
    private val app = InstrumentationRegistry.getInstrumentation().targetContext

    @Test fun configure() {
        val args = InstrumentationRegistry.getArguments()
        assumeTrue(args.getString("networkPolicy") == "true")
        val policy = NetworkPolicy(
            NetworkMode.parse(requireNotNull(args.getString("mode"))),
            args.getString("consent", "false").toBooleanStrict(),
            args.getString("allowRoaming", "false").toBooleanStrict(),
            args.getString("suppressCopies", "true").toBooleanStrict(),
            args.getString("limit")?.toLong(),
        )
        policy.validate()
        val store = NetworkStore(app.noBackupFilesDir)
        store.update(policy)
        if (args.getString("reset") == "true") store.reset()
        assertEquals(policy, store.read().policy)
    }

    @Test fun reservationSurvivesSettingsAndRejectsStaleEpoch() {
        val directory = File(app.cacheDir, UUID.randomUUID().toString())
        check(directory.mkdir())
        try {
            val first = NetworkStore(directory)
            assertEquals(NetworkSettings(), first.read())
            val initial = first.update(NetworkPolicy(NetworkMode.HOT, true, limit = 100L))
            assertTrue(first.persist(initial.epoch, 75, false))
            val second = NetworkStore(directory)
            assertEquals(75L, second.read().used)
            assertFalse(second.persist(initial.epoch, 60, false))
            assertTrue(first.persist(initial.epoch, 57, true))
            assertEquals(57L, second.update(NetworkPolicy()).used)
            assertTrue(first.persist(initial.epoch, 103, false))
            val reset = first.reset()
            assertEquals(0L, reset.used)
            assertFalse(second.persist(initial.epoch, 200, false))
            assertFalse(second.persist(initial.epoch, 50, true))
            assertEquals(reset, second.read())
            val record = directory.listFiles()!!.single { it.extension == "json" }
            record.writeText("{broken")
            assertFalse(first.persist(reset.epoch, 1, false))
            assertThrows(Exception::class.java) { second.read() }
            check(record.delete())
            assertFalse(first.persist(reset.epoch, 2, false))
        } finally { directory.deleteRecursively() }
    }
}

// Only the explicit deployment / handoff tests enter this code path. A host
// may atomically rename a JSON command into the private cache during a run.
internal fun publishNetworkReport(cache: File) {
    val instrumentation = InstrumentationRegistry.getInstrumentation()
    val command = File(cache, "network-command")
    if (command.exists()) {
        val input = JSONObject(command.readText())
        check(command.delete())
        val store = NetworkStore(instrumentation.targetContext.noBackupFilesDir)
        val settings = if (input.optBoolean("reset")) {
            store.reset()
        } else {
            store.update(NetworkPolicy(
                NetworkMode.parse(input.getString("mode")),
                input.getBoolean("consent"),
                input.optBoolean("allowRoaming", false),
                input.optBoolean("suppressCopies", true),
                if (input.isNull("limit")) null else input.getLong("limit"),
            ))
        }
        instrumentation.runOnMainSync { IngressVpnService.applyNetworkSettings(settings) }
    }
    val temp = File(cache, "network-report.tmp")
    temp.writeText(NativeBridge.networkUsage())
    check(temp.renameTo(File(cache, "network-report")))
}
