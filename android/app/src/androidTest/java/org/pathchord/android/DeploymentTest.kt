package org.pathchord.android

import android.net.LocalServerSocket
import android.net.VpnService
import android.os.SystemClock
import androidx.test.core.app.ActivityScenario
import androidx.test.platform.app.InstrumentationRegistry
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Test

/** Opt-in device tests. Neither a provider URL nor a private key is an instrumentation argument. */
class DeploymentTest {
    private val app = InstrumentationRegistry.getInstrumentation().targetContext
    private val arguments = InstrumentationRegistry.getArguments()
    private val store = ProfileStore(app)

    private fun await(ms: Long = 30_000, condition: () -> Boolean) {
        val deadline = SystemClock.elapsedRealtime() + ms
        while (!condition()) {
            check(SystemClock.elapsedRealtime() < deadline) { "VPN state ${IngressVpnService.status}" }
            SystemClock.sleep(100)
        }
    }

    // A host supplies the test graph and its device-local list through run-as,
    // then drives TCP/UDP from the shell UID. No rules or endpoints are baked in.
    @Test fun routeFixture() {
        assumeTrue(arguments.getString("routing") == "true")
        val profile = store.importProfile("Routing check", File(app.cacheDir, "fixture.yaml").readBytes())
        val rules = org.json.JSONArray(File(app.cacheDir, "fixture.json").readText())
        store.saveRules(profile.id, List(rules.length()) { DeviceRule.decode(rules.getJSONObject(it)) })
        val ready = File(app.cacheDir, "routes-ready")
        val stop = File(app.cacheDir, "routes-stop")
        val report = File(app.cacheDir, "routes-report")
        stop.delete()
        report.delete()
        assertNull(VpnService.prepare(app))
        ActivityScenario.launch(MainActivity::class.java).use {
            val selection = ProfileSelection(profile.id, CaptureMode.ALLOW, setOf("com.android.shell"))
            try {
                IngressVpnService.start(app, selection)
                await { IngressVpnService.activeSelection == selection }
                val deadline = SystemClock.elapsedRealtime() + 120_000
                while (!stop.exists() && SystemClock.elapsedRealtime() < deadline) {
                    val snapshot = JSONObject(NativeBridge.manage("""{"op":"snapshot"}"""))
                    if (snapshot.optBoolean("ok")) {
                        val counts = JSONObject()
                        for (key in listOf("routeHits", "routeMisses", "readyPaths", "sessions")) {
                            counts.put(key, snapshot.get(key))
                        }
                        val temp = File(app.cacheDir, "routes-report.tmp")
                        temp.writeText(counts.toString())
                        check(temp.renameTo(report))
                        ready.writeText("ready")
                    }
                    SystemClock.sleep(500)
                }
                assertTrue(stop.exists())
            } finally {
                ready.delete()
                IngressVpnService.stop(app)
                await { IngressVpnService.owner == null && !NativeBridge.running() }
            }
        }
    }

    @Test fun prepareIdentity() {
        assumeTrue(arguments.getString("deployment") == "true")
        val fingerprint = store.fingerprint() ?: store.createIdentity()
        assertEquals(fingerprint, store.fingerprint())
        File(app.cacheDir, "public-fingerprint").writeText(fingerprint)
    }

    // One ADB-forwarded, shell-only stream on a disposable emulator. Replacing
    // the profile never exposes a management port in the shipped client.
    @Test fun verifyProfile() {
        assumeTrue(arguments.getString("deployment") == "true")
        val channel = requireNotNull(arguments.getString("channel"))
        require(channel.matches(Regex("pc-[a-f0-9]{32}")))
        val ready = File(app.cacheDir, "accepting")
        val profile = LocalServerSocket(channel).use { server ->
            ready.writeText(channel)
            try {
                server.accept().use { client ->
                    check(client.peerCredentials.uid in setOf(0, 2000))
                    client.soTimeout = 30_000
                    val input = DataInputStream(client.inputStream)
                    val bytes = ByteArray(input.readInt().also { require(it in 1..4194304) })
                    try {
                        input.readFully(bytes)
                        store.importProfile("Deployment check", bytes).also {
                            DataOutputStream(client.outputStream).writeInt(1)
                        }
                    } finally { bytes.fill(0) }
                }
            } finally { ready.delete() }
        }
        assertNull(VpnService.prepare(app))
        ActivityScenario.launch(MainActivity::class.java).use {
            val selection = ProfileSelection(profile.id, CaptureMode.ALLOW, setOf("com.android.shell"))
            File(app.cacheDir, "network-report").delete()
            val report = File(app.cacheDir, "deployment-report")
            val stop = File(app.cacheDir, "deployment-stop")
            stop.delete()
            report.delete()
            try {
                IngressVpnService.start(app, selection)
                await { IngressVpnService.activeSelection == selection }
                val deadline = SystemClock.elapsedRealtime() + 180_000
                while (!stop.exists() && SystemClock.elapsedRealtime() < deadline) {
                    assertTrue(NativeBridge.running())
                    publishNetworkReport(app.cacheDir)
                    val raw = NativeBridge.manage("""{"op":"snapshot"}""")
                    val data = JSONObject(raw)
                    if (data.optBoolean("ok")) {
                        // Only bounded aggregate evidence leaves the application.
                        val summary = JSONObject()
                        for (key in listOf("sessions", "readyPaths", "sentBytes", "receivedBytes", "egresses", "subscriptions")) {
                            summary.put(key, data.get(key))
                        }
                        val nodes = data.getJSONArray("nodes")
                        summary.put("eligible", (0 until nodes.length()).count { i -> nodes.getJSONObject(i).getBoolean("eligible") })
                        val temp = File(app.cacheDir, "deployment-report.tmp")
                        temp.writeText(summary.toString())
                        check(temp.renameTo(report))
                    }
                    SystemClock.sleep(1000)
                }
                assertTrue(stop.isFile)
            } finally {
                IngressVpnService.stop(app)
                await { IngressVpnService.owner == null && !NativeBridge.running() }
            }
        }
    }

    @Test fun emulatorHandoffAndPackageRemoval() {
        // The external harness changes networks and removes only its own fixture APK.
        assumeTrue(arguments.getString("handoff") == "true")
        val selection = ProfileSelection(ProfileStore.DEFAULT_ID, CaptureMode.ALLOW,
            setOf("org.pathchord.scopefixture", "com.android.shell"))
        val marker = File(app.cacheDir, "handoff")
        val done = File(app.cacheDir, "handoff-done")
        marker.delete()
        done.delete()
        ActivityScenario.launch(MainActivity::class.java).use {
            try {
                IngressVpnService.start(app, selection)
                await { IngressVpnService.activeSelection == selection }
                val service = checkNotNull(IngressVpnService.owner)
                var nextSample = 0L
                await(150_000) {
                    if (IngressVpnService.status == IngressVpnService.Status.ACTIVE) {
                        assertSame(service, IngressVpnService.owner)
                        assertTrue(NativeBridge.running())
                        if (SystemClock.elapsedRealtime() >= nextSample) {
                            publishNetworkReport(app.cacheDir)
                            nextSample = SystemClock.elapsedRealtime() + 500
                        }
                    }
                    marker.writeText("${IngressVpnService.status} ${IngressVpnService.networkAvailable}")
                    done.exists()
                }
                assertNull(IngressVpnService.owner)
                assertEquals(IngressVpnService.Status.FAILED, IngressVpnService.status)
                assertFalse(NativeBridge.running())
            } finally {
                if (IngressVpnService.owner != null) IngressVpnService.stop(app)
                marker.delete()
                done.delete()
            }
        }
    }

    @Test fun ignoresLateNetworkLoss() {
        val networks = DefaultNetwork("wifi")
        assertFalse(networks.available("wifi"))
        assertTrue(networks.available("mobile"))
        val generation = networks.generation
        networks.lost("wifi")
        assertEquals(generation, networks.generation)
        assertEquals("mobile", networks.current)
        networks.lost("mobile")
        assertNull(networks.current)
        assertTrue(networks.available("wifi"))
        assertTrue(networks.generation > generation)
    }

    @Test fun changesAppScopeAndRestoresPreviousVpnOnMissingPackage() {
        assertNull(VpnService.prepare(app))
        ActivityScenario.launch(MainActivity::class.java).use {
            try {
                val allowed = ProfileSelection(ProfileStore.DEFAULT_ID, CaptureMode.ALLOW,
                    setOf("com.android.shell", "com.android.settings"))
                val denied = allowed.copy(mode = CaptureMode.DENY)
                for (selection in listOf(allowed, denied)) {
                    IngressVpnService.start(app, selection)
                    await { IngressVpnService.activeSelection == selection && NativeBridge.running() }
                    assertEquals(selection, store.active())
                }
                IngressVpnService.start(app, allowed.copy(packages = setOf("invalid.pathchord.missing")))
                await { IngressVpnService.lastError != null && IngressVpnService.status == IngressVpnService.Status.ACTIVE }
                assertEquals(denied, store.active())
                assertEquals(denied, IngressVpnService.activeSelection)
                assertTrue(NativeBridge.running())
            } finally {
                IngressVpnService.stop(app)
                await { IngressVpnService.owner == null }
            }
        }
    }
}
