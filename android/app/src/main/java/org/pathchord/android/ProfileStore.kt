package org.pathchord.android

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.system.Os
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileOutputStream
import java.io.InputStream
import java.security.KeyStore
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import org.json.JSONArray
import org.json.JSONObject

internal enum class CaptureMode { ALL, ALLOW, DENY }

internal data class ProfileInfo(val id: String, val name: String)

internal data class ProfileSelection(
    val id: String,
    val mode: CaptureMode = CaptureMode.ALL,
    val packages: Set<String> = emptySet(),
) {
    internal fun validate() {
        require(mode != CaptureMode.ALL || packages.isEmpty())
        require(mode != CaptureMode.ALLOW || packages.isNotEmpty())
        require(packages.none { it.isBlank() || it != it.trim() })
    }
}

/** Blocking storage for the single-process host. Only opaque IDs become filenames. */
internal class ProfileStore(
    private val context: Context,
    private val namespace: String = "pathchord-v1",
) {
    companion object {
        const val DEFAULT_ID = "default"
        private const val MAX_PROFILE = 4 * 1024 * 1024
        private const val IV_BYTES = 12
        private const val TAG_BITS = 128
        private val files = Any()
        private val activation = Any()
    }

    init {
        require(namespace.matches(Regex("[a-z0-9-]{1,64}")))
    }

    private val directory: File by lazy {
        val base = context.noBackupFilesDir.canonicalFile
        File(base, namespace).also {
            check(it.canonicalFile == it && (it.mkdir() || it.isDirectory))
        }
    }

    private fun record(name: String): File =
        File(directory, name).also { check(it.canonicalFile == it && it.parentFile == directory) }

    private fun key(identity: Boolean, create: Boolean): SecretKey {
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val alias = if (identity) "$namespace.identity" else "$namespace.storage"
        val existing = store.getKey(alias, null)
        if (existing != null) return existing as SecretKey
        // Never replace a missing key under existing ciphertext, even on a later write.
        check(create && !record(alias).exists()) { "Android storage key unavailable" }
        val spec = KeyGenParameterSpec.Builder(
            alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        ).setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build()
        val generated = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
            .apply { init(spec) }.generateKey()
        check(record(alias).createNewFile())
        return generated
    }

    // Android Keystore supplies a fresh IV. Authentication binds a record to its role and ID.
    private fun encrypt(purpose: String, bytes: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key(purpose == "identity", true))
        cipher.updateAAD("$namespace/$purpose".toByteArray())
        val iv = cipher.iv
        check(iv.size == IV_BYTES)
        return iv + cipher.doFinal(bytes)
    }

    private fun decrypt(purpose: String, bytes: ByteArray): ByteArray {
        require(bytes.size >= IV_BYTES + TAG_BITS / 8)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(
            Cipher.DECRYPT_MODE, key(purpose == "identity", false),
            GCMParameterSpec(TAG_BITS, bytes, 0, IV_BYTES)
        )
        cipher.updateAAD("$namespace/$purpose".toByteArray())
        return cipher.doFinal(bytes, IV_BYTES, bytes.size - IV_BYTES)
    }

    private fun write(name: String, bytes: ByteArray) {
        val destination = record(name)
        val ciphertext = encrypt(name, bytes)
        val tmp = File.createTempFile("sealed-", ".tmp", directory)
        try {
            FileOutputStream(tmp).use {
                it.write(ciphertext)
                it.fd.sync()
            }
            // rename reports errors, so activation can roll back a failed commit.
            Os.rename(tmp.path, destination.path)
        } finally {
            tmp.delete()
        }
    }

    private fun readRecord(name: String): ByteArray? {
        val file = record(name)
        if (!file.exists()) return null
        return decrypt(name, file.readBytes())
    }

    private fun index(): JSONObject =
        readRecord("profiles")?.let { JSONObject(String(it, Charsets.UTF_8)) } ?: JSONObject()

    fun profiles(): List<ProfileInfo> = synchronized(files) {
        val index = index()
        listOf(ProfileInfo(DEFAULT_ID, "Direct")) + index.keys().asSequence().map {
            ProfileInfo(it, index.getString(it))
        }.sortedBy { it.name }
    }

    fun read(id: String): ByteArray = synchronized(files) {
        if (id == DEFAULT_ID) return context.assets.open("ingress-tun.yaml").use { it.readBytes() }
        require(UUID.fromString(id).toString() == id && index().has(id))
        checkNotNull(readRecord(id))
    }

    private fun readLimited(stream: InputStream, limit: Int): ByteArray {
        val output = ByteArrayOutputStream()
        val buffer = ByteArray(8192)
        while (true) {
            val size = stream.read(buffer)
            if (size == -1) break
            require(size > 0 && size <= limit - output.size())
            output.write(buffer, 0, size)
        }
        return output.toByteArray()
    }

    fun importProfile(name: String, stream: InputStream): ProfileInfo {
        val bytes = readLimited(stream, MAX_PROFILE)
        return try {
            importProfile(name, bytes)
        } finally {
            bytes.fill(0)
        }
    }

    fun importProfile(name: String, yaml: ByteArray, copyRulesFrom: String? = null): ProfileInfo {
        val label = name.trim()
        require(label.length in 1..128 && label.none {
            it.isISOControl() || it.category == CharCategory.FORMAT
        })
        require(yaml.size in 1..MAX_PROFILE && NativeBridge.validateProfile(yaml))
        val profile = ProfileInfo(UUID.randomUUID().toString(), label)
        synchronized(files) {
            val updated = index().put(profile.id, label)
            val created = mutableListOf<String>()
            try {
                fun stage(key: String, data: ByteArray) {
                    write(key, data)
                    created.add(key)
                }
                stage(profile.id, yaml)
                if (copyRulesFrom != null) {
                    val settings = routeSettings(copyRulesFrom)
                    for (key in listOf(settings.ip, settings.site).filter { it.isNotEmpty() }) {
                        val bytes = geoBytes(copyRulesFrom, key)
                        try { stage("geo-${profile.id}-$key", bytes) } finally { bytes.fill(0) }
                    }
                    stage("routes-${profile.id}", settings.copy(revision = UUID.randomUUID().toString()).encode())
                }
                write("profiles", updated.toString().toByteArray())
            } catch (e: Exception) {
                created.forEach { record(it).delete() }
                throw e
            }
        }
        return profile
    }

    private fun routeKey(id: String): String {
        require(id == DEFAULT_ID || (UUID.fromString(id).toString() == id && index().has(id)))
        return "routes-$id"
    }

    fun routeSettings(id: String): RouteSettings = synchronized(files) {
        readRecord(routeKey(id))?.let { RouteSettings.decode(it) } ?: RouteSettings()
    }

    fun routes(id: String): List<DeviceRule> = routeSettings(id).rules

    private fun geoBytes(id: String, key: String): ByteArray {
        if (key.isEmpty()) return byteArrayOf()
        require(UUID.fromString(key).toString() == key)
        return checkNotNull(readRecord("geo-$id-$key"))
    }

    fun routePayload(id: String): RoutePayload = synchronized(files) {
        val settings = routeSettings(id)
        RoutePayload(settings.revision, settings.nativeRules(),
            if (settings.rules.any { it.enabled && it.geoIps.isNotEmpty() }) geoBytes(id, settings.ip) else byteArrayOf(),
            if (settings.rules.any { it.enabled && it.geoSites.isNotEmpty() }) geoBytes(id, settings.site) else byteArrayOf())
    }

    fun saveRules(id: String, rules: List<DeviceRule>) = synchronized(files) {
        val next = routeSettings(id).copy(revision = UUID.randomUUID().toString(), rules = rules)
        RoutePayload(next.revision, next.nativeRules(), geoBytes(id, next.ip), geoBytes(id, next.site)).use {
            require(it.validate())
        }
        write(routeKey(id), next.encode())
    }

    fun importGeo(id: String, site: Boolean, stream: InputStream) {
        val bytes = readLimited(stream, 16 * 1024 * 1024)
        require(bytes.isNotEmpty())
        synchronized(files) {
            val old = routeSettings(id)
            val previous = if (site) old.site else old.ip
            val key = UUID.randomUUID().toString()
            val next = if (site) old.copy(site = key, revision = key) else old.copy(ip = key, revision = key)
            val path = "geo-$id-$key"
            RoutePayload(key, next.nativeRules(), if (site) geoBytes(id, next.ip) else bytes,
                if (site) bytes else geoBytes(id, next.site)).use {
                require(it.validate())
                // Publish the encrypted index only once the new data is durable.
                write(path, bytes)
                try {
                    write(routeKey(id), next.encode())
                } catch (e: Exception) {
                    record(path).delete()
                    throw e
                }
                if (previous.isNotEmpty()) record("geo-$id-$previous").delete()
            }
        }
    }

    fun active(): ProfileSelection? = synchronized(files) {
        val data = readRecord("selected") ?: return null
        val json = JSONObject(String(data, Charsets.UTF_8))
        require(json.getInt("version") == 1)
        val packages = json.getJSONArray("packages")
        ProfileSelection(
            json.getString("id"),
            CaptureMode.valueOf(json.getString("mode")),
            (0 until packages.length()).map { packages.getString(it) }.toSet(),
        ).also { it.validate() }
    }

    /**
     * Keep file locks out of host callbacks. A failed replacement never updates the durable
     * selection. Only the host's successful start callback can establish actual VPN status.
     */
    fun activate(
        candidate: ProfileSelection,
        start: (ProfileSelection) -> Boolean,
        stop: () -> Unit = {},
    ): Boolean = synchronized(activation) {
        val next = candidate.copy(packages = candidate.packages.toSet())
        val previous = active()
        try {
            next.validate()
            val yaml = read(next.id)
            try {
                if (!NativeBridge.validateProfile(yaml)) return false
            } finally {
                yaml.fill(0)
            }
        } catch (_: Exception) {
            return false
        }
        stop()
        try {
            if (start(next)) {
                val data = JSONObject().put("version", 1).put("id", next.id)
                    .put("mode", next.mode.name).put("packages", JSONArray(next.packages.sorted()))
                synchronized(files) { write("selected", data.toString().toByteArray()) }
                return true
            }
        } catch (_: Exception) {
            // Both start and publication failures require the same cleanup.
        }
        stop()
        if (previous != null) {
            val restored = try { start(previous) } catch (_: Exception) { false }
            if (!restored) stop()
        }
        false
    }

    // Guided enrollment has its own stable ID. Existing YAML identities remain untouched.
    fun pairingId(): String = synchronized(files) {
        readRecord("pairing-id")?.let { bytes ->
            return String(bytes, Charsets.UTF_8).also { require(it.matches(Regex("android-[a-f0-9]{32}"))) }
        }
        val random = ByteArray(16).also { java.security.SecureRandom().nextBytes(it) }
        "android-${random.toHexString()}".also { write("pairing-id", it.toByteArray()) }
    }

    fun verifyPins(card: ConnectionCard) = synchronized(files) {
        val bytes = card.json.toByteArray()
        for (profile in profiles()) {
            val existing = read(profile.id)
            try {
                if (!NativeBridge.acceptsCard(existing, bytes)) throw PinConflict()
            } finally { existing.fill(0) }
        }
    }

    fun importCard(card: ConnectionCard): ProfileInfo = synchronized(files) {
        verifyPins(card)
        val yaml = NativeBridge.pairingProfile(card.json.toByteArray(), pairingId())
        try {
            importProfile(card.id, yaml)
        } finally { yaml.fill(0) }
    }

    fun readCard(stream: InputStream) = ConnectionCard.parse(readLimited(stream, 16 * 1024))

    fun identity(): ByteArray? = synchronized(files) { readRecord("identity") }

    fun fingerprint(): String? {
        val privateKey = identity() ?: return null
        return try {
            NativeBridge.fingerprint(privateKey).also { check(it.isNotEmpty()) }
        } finally {
            privateKey.fill(0)
        }
    }

    fun createIdentity(): String = synchronized(files) {
        check(!record("identity").exists())
        val privateKey = NativeBridge.generateIdentity()
        try {
            val fingerprint = NativeBridge.fingerprint(privateKey)
            check(fingerprint.isNotEmpty())
            write("identity", privateKey)
            fingerprint
        } finally {
            privateKey.fill(0)
        }
    }
}
