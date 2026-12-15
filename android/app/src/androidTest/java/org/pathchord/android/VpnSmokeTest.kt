package org.pathchord.android

import android.content.Intent
import android.net.VpnService
import android.os.SystemClock
import androidx.test.core.app.ActivityScenario
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.pathchord.android.IngressVpnService.Status

class VpnSmokeTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val app = instrumentation.targetContext

    private fun command(action: String) {
        app.startService(Intent(app, IngressVpnService::class.java).setAction(action))
    }

    private fun await(timeoutMs: Long = 30_000, condition: () -> Boolean) {
        val end = SystemClock.elapsedRealtime() + timeoutMs
        while (!condition()) {
            if (SystemClock.elapsedRealtime() >= end) {
                fail("Timed out with VPN state ${IngressVpnService.status}")
            }
            SystemClock.sleep(50)
        }
    }

    @Test fun denied() {
        ActivityScenario.launch(MainActivity::class.java).use {
            assertNotNull(VpnService.prepare(app))
            command(IngressVpnService.START)
            await { IngressVpnService.status == Status.DENIED && IngressVpnService.owner == null }
            assertFalse(NativeBridge.running())
        }
    }

    private fun checkAdmission() {
        val root = File(app.cacheDir, "admission-test")
        try {
            val config = File(root, "config/ingress.yaml")
            config.parentFile!!.mkdirs()
            val example = app.assets.open("ingress-tun.yaml").bufferedReader().use { it.readText() }
            for (invalid in listOf(
                "invalid: [",
                example.replace("198.18.0.1/30", "198.18.0.3/30"),
                example.replace("mtu: 1500", "mtu: 1000"),
                example.replace("type: tun", "type: mixed")
            )) {
                config.writeText(invalid)
                assertFalse(NativeBridge.validateProfile(config.readBytes()))
            }
            config.writeText(example)
            assertTrue(NativeBridge.validateProfile(config.readBytes()))
            assertFalse(NativeBridge.start(root.path, -1, app, systemTrustRoots(), config.readBytes(),
                byteArrayOf(), "[]".toByteArray(), byteArrayOf(), byteArrayOf()))
            assertFalse(NativeBridge.running())
        } finally {
            root.deleteRecursively()
        }
    }

    // The host UID bypasses VPN capture. An external peer drives traffic after
    // the marker appears and signals completion through run-as on the debug app.
    @Test fun packetForwarding() {
        assumeTrue(InstrumentationRegistry.getArguments().getString("packet") == "true")
        val ready = File(app.cacheDir, "packet-ready")
        val stop = File(app.cacheDir, "packet-stop")
        ActivityScenario.launch(MainActivity::class.java).use {
            ready.delete()
            stop.delete()
            try {
                assertNotNull(ProfileStore(app).active())
                assertNull(VpnService.prepare(app))
                app.startForegroundService(Intent(app, IngressVpnService::class.java)
                    .setAction(IngressVpnService.START))
                await { IngressVpnService.status == Status.ACTIVE && NativeBridge.running() }
                assertTrue(ready.createNewFile())
                await(90_000) {
                    assertTrue(NativeBridge.running())
                    stop.isFile
                }
            } finally {
                ready.delete()
                stop.delete()
                command(IngressVpnService.STOP)
                await { IngressVpnService.owner == null && !NativeBridge.running() }
            }
        }
    }

    @Test fun lifecycle() {
        assertEquals(1, NativeBridge.version())
        checkAdmission()
        ActivityScenario.launch(MainActivity::class.java).use { activity ->
            assertNull(VpnService.prepare(app))
            command(IngressVpnService.START)
            await { IngressVpnService.status == Status.ACTIVE }
            val original = checkNotNull(IngressVpnService.owner)
            command(IngressVpnService.START)
            activity.recreate()
            instrumentation.waitForIdleSync()
            assertSame(original, IngressVpnService.owner)
            assertEquals(Status.ACTIVE, IngressVpnService.status)
            assertTrue(NativeBridge.running())

            command(IngressVpnService.STOP)
            original.onRevoke()
            await { IngressVpnService.owner == null }
            assertFalse(NativeBridge.running())

            command(IngressVpnService.START)
            await { IngressVpnService.status == Status.ACTIVE }
            original.onRevoke()
            instrumentation.waitForIdleSync()
            assertTrue(NativeBridge.running())
            checkNotNull(IngressVpnService.owner).onRevoke()
            await { IngressVpnService.status == Status.DENIED && IngressVpnService.owner == null }
            assertFalse(NativeBridge.running())
        }
    }
}
