package org.pathchord.android

import java.io.File
import java.io.FileOutputStream
import java.util.concurrent.atomic.AtomicLong
import android.system.Os
import android.system.OsConstants
import org.json.JSONArray
import org.json.JSONObject

internal enum class NetworkMode(val wire: String, val label: Int, val description: Int) {
    SYSTEM("system", R.string.mode_system, R.string.mode_system_description),
    COLD("cold", R.string.mode_cold, R.string.mode_cold_description),
    HOT("hot", R.string.mode_hot, R.string.mode_hot_description),
    AGGREGATE("aggregate", R.string.mode_aggregate, R.string.mode_aggregate_description);

    companion object {
        fun parse(name: String) = entries.single { it.wire == name }
    }
}

internal data class NetworkPolicy(
    val mode: NetworkMode = NetworkMode.SYSTEM,
    val consent: Boolean = false,
    val allowRoaming: Boolean = false,
    val suppressCopies: Boolean = true,
    val limit: Long? = null,
) {
    fun validate() {
        require((mode == NetworkMode.SYSTEM) == !consent)
        require(limit == null || limit > 0)
    }

    fun needsCellular(wifi: Boolean): Boolean = consent && when (mode) {
        NetworkMode.SYSTEM -> false
        NetworkMode.COLD -> !wifi
        NetworkMode.HOT, NetworkMode.AGGREGATE -> true
    }
}

internal data class NetworkSettings(
    val policy: NetworkPolicy = NetworkPolicy(),
    val used: Long = 0,
    val epoch: Long = 1,
) {
    init {
        policy.validate()
        require(used >= 0 && epoch > 0)
    }

    fun encode(): JSONObject = JSONObject()
        .put("version", 1)
        .put("mode", policy.mode.wire)
        .put("consent", policy.consent)
        .put("allowRoaming", policy.allowRoaming)
        .put("suppressCopies", policy.suppressCopies)
        .put("limit", policy.limit ?: JSONObject.NULL)
        .put("used", used)
        .put("epoch", epoch)

    companion object {
        fun decode(input: String): NetworkSettings {
            val state = JSONObject(input)
            require(state.getInt("version") == 1)
            return NetworkSettings(
                NetworkPolicy(
                    NetworkMode.parse(state.getString("mode")),
                    state.getBoolean("consent"),
                    state.getBoolean("allowRoaming"),
                    state.getBoolean("suppressCopies"),
                    if (state.get("limit") == JSONObject.NULL) null else state.getLong("limit"),
                ),
                state.getLong("used"), state.getLong("epoch"),
            )
        }
    }
}

/** One device ledger, shared by service generations and all profiles. Never
 * invoke native code while holding this lock: reservation callbacks are synchronous. */
internal class NetworkStore(private val directory: File) {
    companion object { private val lock = Any() }

    private val record = File(directory, "network-policy-v1.json")
    private val initialized = File(directory, "network-policy-initialized")

    fun read(): NetworkSettings = synchronized(lock) {
        // Distinguish the first launch from I/O, permission or parse errors.
        try {
            NetworkSettings.decode(record.readText())
        } catch (e: java.io.FileNotFoundException) {
            if (record.exists() || initialized.exists() || !directory.isDirectory || !directory.canRead()) throw e
            NetworkSettings()
        }
    }

    private fun save(next: NetworkSettings): NetworkSettings {
        val temp = File.createTempFile("network-", ".tmp", directory)
        try {
            FileOutputStream(temp).use {
                it.write(next.encode().toString().toByteArray())
                it.fd.sync()
            }
            Os.rename(temp.path, record.path)
            if (!initialized.exists()) check(initialized.createNewFile())
            val fd = Os.open(directory.path, OsConstants.O_RDONLY, 0)
            try { Os.fsync(fd) } finally { Os.close(fd) }
            return next
        } finally {
            temp.delete()
        }
    }

    fun update(policy: NetworkPolicy): NetworkSettings = synchronized(lock) {
        save(read().copy(policy = policy))
    }

    fun reset(): NetworkSettings = synchronized(lock) {
        val previous = read()
        save(previous.copy(used = 0, epoch = Math.addExact(previous.epoch, 1L)))
    }

    /** The persisted high-water mark includes credit reserved by Rust before
     * use. Only an orderly stop may return unused credit for the same epoch. */
    fun persist(epoch: Long, bytes: Long, settle: Boolean): Boolean = synchronized(lock) {
        runCatching {
            val previous = read()
            if (epoch != previous.epoch || bytes < 0 || (!settle && bytes < previous.used)) return false
            if (bytes != previous.used) save(previous.copy(used = bytes))
            true
        }.getOrDefault(false)
    }
}

internal data class PhysicalLink<T>(
    val network: T,
    val kind: String,
    val metered: Boolean,
    val roaming: Boolean,
)

internal data class BoundLink<T>(val id: Long, val link: PhysicalLink<T>)

internal data class NetworkPlan<T>(
    val generation: Long,
    val settings: NetworkSettings,
    val primary: BoundLink<T>?,
    val cellular: BoundLink<T>?,
) {
    val bindings = listOfNotNull(primary, cellular).distinctBy { it.id }

    fun encode(): String = settings.encode().removeVersion().put("generation", generation)
        .put("primary", primary?.id ?: JSONObject.NULL)
        .put("cellular", cellular?.id ?: JSONObject.NULL)
        .put("networks", JSONArray().apply {
            bindings.forEach { entry ->
                put(JSONObject().put("id", entry.id).put("kind", entry.link.kind)
                    .put("metered", entry.link.metered).put("roaming", entry.link.roaming))
            }
        }).toString()

    private fun JSONObject.removeVersion() = apply { remove("version") }

    fun resolve(id: Long): PhysicalLink<T>? = bindings.firstOrNull { it.id == id }?.link

    companion object {
        private val next = AtomicLong()

        fun <T> select(
            previous: NetworkPlan<T>?,
            settings: NetworkSettings,
            system: PhysicalLink<T>?,
            wifi: PhysicalLink<T>?,
            mobile: PhysicalLink<T>?,
        ): NetworkPlan<T> {
            val policy = settings.policy
            fun permitted(link: PhysicalLink<T>?) = link?.takeIf { !it.roaming || policy.allowRoaming }
            val preferred = permitted(wifi)
            val fallback = permitted(mobile)?.takeIf { policy.needsCellular(preferred != null) }
            val chosen = if (policy.mode == NetworkMode.SYSTEM) permitted(system) else preferred ?: fallback
            fun bind(link: PhysicalLink<T>): BoundLink<T> =
                previous?.bindings?.firstOrNull { it.link == link } ?: BoundLink(next.incrementAndGet(), link)
            val primary = chosen?.let(::bind)
            val secondary = when {
                fallback == null -> null
                chosen == fallback -> primary
                else -> bind(fallback)
            }
            if (previous != null && previous.settings == settings &&
                previous.primary == primary && previous.cellular == secondary) return previous
            return NetworkPlan(next.incrementAndGet(), settings, primary, secondary)
        }
    }
}

internal data class TransportUsage(
    val id: Long, val kind: String, val metered: Boolean, val roaming: Boolean,
    val sent: Long, val received: Long,
)

internal data class Usage(
    val mode: String, val remaining: Long?, val used: Long, val blocked: Boolean,
    val networks: List<TransportUsage>, val egresses: Map<String, String>, val reason: String?,
) {
    companion object {
        fun decode(input: String): Usage? {
            val json = JSONObject(input)
            if (!json.has("mode")) return null
            val networks = json.getJSONArray("networks")
            val egresses = json.optJSONObject("egresses") ?: JSONObject()
            return Usage(
                json.getString("mode"),
                if (json.isNull("remaining")) null else json.getLong("remaining"),
                json.getLong("used"),
                json.getBoolean("blocked"),
                List(networks.length()) { i ->
                    val link = networks.getJSONObject(i)
                    TransportUsage(
                        link.getLong("id"), link.getString("kind"),
                        link.getBoolean("metered"), link.getBoolean("roaming"),
                        link.getLong("sent"), link.getLong("received"),
                    )
                },
                egresses.keys().asSequence().associateWith { egresses.getString(it) },
                if (json.isNull("reason")) null else json.getString("reason"),
            )
        }
    }
}
