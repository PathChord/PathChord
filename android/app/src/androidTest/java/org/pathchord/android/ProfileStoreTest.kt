package org.pathchord.android

import android.content.pm.ApplicationInfo
import android.system.Os
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import java.security.KeyStore
import java.util.UUID
import org.junit.After
import org.junit.Assert.*
import org.junit.Test

class ProfileStoreTest {
    private val app = InstrumentationRegistry.getInstrumentation().targetContext
    private val scope = "test-" + UUID.randomUUID()
    private val directory = File(app.noBackupFilesDir, scope)
    private val store = ProfileStore(app, scope)
    private val builtin = ProfileSelection(ProfileStore.DEFAULT_ID)
    private val example by lazy { store.read(builtin.id) }

    private fun keys() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    @After fun cleanup() {
        directory.deleteRecursively()
        val keys = keys()
        for (alias in listOf("$scope.identity", "$scope.storage")) {
            if (keys.containsAlias(alias)) keys.deleteEntry(alias)
        }
    }

    private fun rejected(block: () -> Unit) {
        try {
            block()
            fail("Expected the operation to fail closed")
        } catch (_: Exception) {
            // Never add private data or native validation details to test output.
        }
    }

    @Test fun editorCopyKeepsOriginalRulesAndRunningSelection() {
        val original = example.copyOf()
        val rule = DeviceRule(ports = listOf(443))
        store.saveRules(builtin.id, listOf(rule))
        assertTrue(store.activate(builtin, { true }))
        val view = org.json.JSONObject(NativeBridge.editProfile(original, false))
        assertTrue(view.getBoolean("valid"))
        val rows = view.getJSONArray("rows")
        rows.getJSONObject(2).getJSONObject("spec").put("action", "reject")
        val review = org.json.JSONObject(NativeBridge.editProfile(rows.toString().toByteArray(), true))
        assertTrue(review.getBoolean("valid"))
        val next = store.importProfile("Edited", review.getString("yaml").toByteArray(), builtin.id)
        assertEquals(listOf(rule), store.routes(next.id))
        assertEquals(builtin, store.active())
        assertArrayEquals(original, store.read(builtin.id))
        assertTrue(store.read(next.id).decodeToString().contains("reject"))
        assertFalse(File(directory, next.id).readText().contains("reject"))
    }

    @Test fun guidedPairingPreservesIdentityPinsAndActiveSelection() {
        val id = store.pairingId()
        assertTrue(id.matches(Regex("android-[0-9a-f]{32}")))
        assertEquals(id, ProfileStore(app, scope).pairingId())
        val key = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"
        val request = """{"kind":"request","v":1,"ingressId":"$id","publicKey":"$key"}"""
        assertArrayEquals(request.toByteArray(), readQr(requestQr(request)))
        rejected { ConnectionCard.parse(request.toByteArray()) }
        val card = ConnectionCard.manual("exit", key, "::1", "7443")
        assertEquals(listOf("[::1]:7443"), card.endpoints)
        assertEquals(card, store.readCard(card.json.byteInputStream()))
        assertEquals(card, ConnectionCard.parse(readQr(requestQr(card.json))))
        rejected { store.readCard(" ".repeat(16385).byteInputStream()) }
        assertTrue(store.activate(builtin, { true }))
        val saved = store.importCard(card)
        val yaml = store.read(saved.id)
        assertTrue(yaml.decodeToString().contains(id))
        assertTrue(NativeBridge.requiresIdentity(yaml))
        val changed = ConnectionCard.manual("exit", key.replace("AQEBA", "BQEBA"), "::1", "7443")
        assertThrows(PinConflict::class.java) { store.importCard(changed) }
        assertEquals(2, store.profiles().size)
        assertEquals(builtin, store.active())
        assertArrayEquals(yaml, store.read(saved.id))
    }

    @Test fun routeRulesArePrivateValidatedAndIsolatedPerProfile() {
        val second = store.importProfile("Separate", example)
        val rule = DeviceRule(ports = listOf(443), networks = listOf("192.0.2.0/24"),
            hosts = listOf("*.private-fixture.test"), action = "proxy", targets = listOf("node-a"))
        store.saveRules(builtin.id, listOf(rule))
        assertEquals(listOf(rule), ProfileStore(app, scope).routes(builtin.id))
        assertTrue(store.routes(second.id).isEmpty())
        assertFalse(File(directory, "routes-default").readBytes().decodeToString().contains("private-fixture"))
        val saved = store.routeSettings(builtin.id)
        rejected { store.saveRules(builtin.id, listOf(rule.copy(ports = listOf(0)))) }
        rejected { store.saveRules(builtin.id, listOf(rule, rule)) }
        rejected { store.importGeo(builtin.id, false, "broken".byteInputStream()) }
        rejected { store.saveRules("../other", listOf(rule)) }
        assertEquals(saved, store.routeSettings(builtin.id))
        store.routePayload(builtin.id).use { assertTrue(it.validate()) }
        val appRule = rule.copy(apps = listOf("com.android.shell"))
        if (android.os.Build.VERSION.SDK_INT < 29) {
            rejected { store.saveRules(second.id, listOf(appRule)) }
        } else {
            store.saveRules(second.id, listOf(appRule))
            assertEquals(listOf(appRule), store.routes(second.id))
        }
        assertArrayEquals(example, store.read(builtin.id))
    }

    @Test fun rejectInvalidGraphsBeforePublication() {
        val yaml = String(example)
        for (invalid in listOf(
            "$yaml\n---\n$yaml",
            yaml.replace("type: tun", "type: tproxy"),
            yaml.replace("198.18.0.1/30", "198.18.0.1/31"),
            "$yaml\n---\napiVersion: pathchord.io/v1\nkind: IngressService\n" +
                "metadata: {name: host}\nspec: {credentialsDir: ../outside}\n",
            "$yaml\n---\napiVersion: pathchord.io/v1\nkind: GeoIpDatabase\n" +
                "metadata: {name: ip}\nspec: {path: /etc/hosts}\n",
        )) {
            rejected { store.importProfile("invalid", invalid.toByteArray()) }
        }
        rejected { store.read("../identity") }
        rejected { store.importProfile("large", ByteArray(4 * 1024 * 1024 + 1).inputStream()) }
        assertEquals(listOf(builtin.id), store.profiles().map { it.id })
        assertNull(store.active())
    }

    @Test fun importsStayEncryptedAndSelectionSurvivesReopen() {
        assertEquals(0, app.applicationInfo.flags and ApplicationInfo.FLAG_ALLOW_BACKUP)
        val profile = store.importProfile("Imported", example.inputStream())
        val second = store.importProfile("Second", example)
        assertNull(store.active())
        val selected = ProfileSelection(profile.id, CaptureMode.ALLOW, setOf("com.android.settings"))
        assertTrue(store.activate(selected, { true }))
        val reopened = ProfileStore(app, scope)
        assertEquals(selected, reopened.active())
        assertEquals(profile, reopened.profiles().single { it.id == profile.id })
        assertArrayEquals(example, reopened.read(profile.id))
        for (entry in directory.listFiles()!!) {
            val content = entry.readText(Charsets.ISO_8859_1)
            assertFalse(content.contains("apiVersion"))
            assertFalse(content.contains("com.android.settings"))
            assertFalse(content.contains("Imported"))
        }
        File(directory, profile.id).writeBytes(File(directory, second.id).readBytes())
        rejected { reopened.read(profile.id) }
        assertFalse(reopened.activate(selected, { fail("must not start"); false }, { fail("must not stop") }))
        assertEquals(selected, reopened.active())
    }

    @Test fun rejectedScopeAndFailedReplacementPreservePriorSelection() {
        assertTrue(store.activate(builtin, { true }))
        val next = ProfileSelection(store.importProfile("New", example).id)
        for (invalid in listOf(
            next.copy(mode = CaptureMode.ALLOW),
            next.copy(packages = setOf("com.android.settings")),
            next.copy(id = "../outside"),
        )) {
            assertFalse(store.activate(invalid, { fail("must not start"); false }, { fail("must not stop") }))
        }
        val attempts = mutableListOf<ProfileSelection>()
        var running: ProfileSelection? = builtin
        assertFalse(store.activate(next, {
            attempts.add(it)
            running = it
            it == builtin
        }, { running = null }))
        assertEquals(listOf(next, builtin), attempts)
        assertEquals(builtin, running)
        assertEquals(builtin, store.active())
        assertFalse(store.activate(next, { running = it; false }, { running = null }))
        assertNull(running)
        assertEquals(builtin, store.active())
    }

    @Test fun failedCommitStopsCandidateAndRestartsPrevious() {
        assertTrue(store.activate(builtin, { true }))
        val next = ProfileSelection(store.importProfile("New", example).id)
        val attempts = mutableListOf<ProfileSelection>()
        try {
            assertFalse(store.activate(next, {
                attempts.add(it)
                if (it == next) Os.chmod(directory.path, 320) // 0500, no write access
                true
            }, { Os.chmod(directory.path, 448) })) // 0700
        } finally {
            Os.chmod(directory.path, 448)
        }
        assertEquals(listOf(next, builtin), attempts)
        assertEquals(builtin, store.active())
    }

    @Test fun missingIdentityKeyDoesNotGenerateNewTrust() {
        assertNull(store.identity())
        assertNull(store.fingerprint())
        val public = store.createIdentity()
        assertTrue(public.isNotBlank())
        assertEquals(public, ProfileStore(app, scope).fingerprint())
        val file = File(directory, "identity")
        val original = file.readBytes()
        assertFalse(file.readText(Charsets.ISO_8859_1).contains("PRIVATE KEY"))
        rejected { store.createIdentity() }
        keys().deleteEntry("$scope.identity")
        rejected { store.identity() }
        rejected { store.fingerprint() }
        rejected { store.createIdentity() }
        assertFalse(keys().containsAlias("$scope.identity"))
        assertArrayEquals(original, file.readBytes())
    }

    @Test fun missingProfileKeyCannotOverwriteStoredProfiles() {
        val id = store.importProfile("Private", example).id
        val encrypted = File(directory, id)
        val original = encrypted.readBytes()
        keys().deleteEntry("$scope.storage")
        rejected { store.read(id) }
        rejected { store.importProfile("Replacement", example) }
        assertFalse(keys().containsAlias("$scope.storage"))
        assertArrayEquals(original, encrypted.readBytes())
    }
}
