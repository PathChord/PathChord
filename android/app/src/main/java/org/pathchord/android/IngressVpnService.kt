package org.pathchord.android

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.IntentFilter
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.VpnService
import android.os.Build
import java.net.InetAddress
import java.net.InetSocketAddress
import android.os.Handler
import android.os.Looper
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/** Ignore out-of-order losses after Android has already selected a successor. */
internal class DefaultNetwork<T : Any>(initial: T?) {
    var current: T? = initial
        private set
    var generation = 0L
        private set

    fun available(network: T): Boolean {
        if (network == current) return false
        current = network
        generation++
        return true
    }

    fun lost(network: T) {
        if (current != network) return
        current = null
        generation++
    }
}

// Identity distinguishes consecutive failures with the same sanitized reason.
internal class ActivationFailure(val reason: String)

class IngressVpnService : VpnService() {
    companion object {
        const val START = "org.pathchord.android.START"
        const val STOP = "org.pathchord.android.STOP"
        private const val CHANNEL = "vpn"
        private const val NOTIFICATION = 1
        private val worker = Executors.newSingleThreadScheduledExecutor()

        @Volatile internal var owner: IngressVpnService? = null
            private set
        @Volatile internal var status = Status.STOPPED
            private set
        @Volatile internal var activeSelection: ProfileSelection? = null
            private set
        internal val appliedPolicy: AppliedPolicy?
            get() = owner?.policy?.takeIf { status == Status.ACTIVE && it.selection == activeSelection }
        @Volatile internal var networkAvailable = false
            private set
        @Volatile internal var lastError: ActivationFailure? = null
            private set

        @Volatile internal var networkNotice: Int? = null
            private set

        // Call on the main thread after storing the device-local choice.
        internal fun applyNetworkSettings(settings: NetworkSettings) {
            owner?.let { service ->
                if (service.watching && !service.closing) {
                    try {
                        service.networks.apply(settings)
                    } catch (_: Exception) {
                        service.close(Status.FAILED)
                        throw IllegalStateException("Network policy unavailable")
                    }
                }
            }
        }

        internal fun start(context: Context, selection: ProfileSelection, revision: String? = null) {
            selection.validate()
            context.startForegroundService(Intent(context, IngressVpnService::class.java)
                .setAction(START)
                .putExtra("profile", selection.id)
                .putExtra("revision", revision)
                .putExtra("mode", selection.mode.name)
                .putExtra("packages", selection.packages.toTypedArray()))
        }

        internal fun stop(context: Context) {
            context.startService(Intent(context, IngressVpnService::class.java).setAction(STOP))
        }
    }

    enum class Status { STOPPED, STARTING, ACTIVE, STOPPING, DENIED, FAILED }

    @Volatile private var policy: AppliedPolicy? = null
    internal val routeRevision get() = policy?.routes?.revision.orEmpty()
    private data class StartRequest(val selection: ProfileSelection, val revision: String?)

    // Rust passes only literal TUN addresses. Never resolve a name or log a tuple here.
    fun flowPackages(protocol: Int, source: String, sourcePort: Int, target: String, targetPort: Int): String {
        if (Build.VERSION.SDK_INT < 29 || closing || owner !== this) return ""
        return try {
            val uid = connectivity.getConnectionOwnerUid(protocol,
                InetSocketAddress(InetAddress.getByName(source), sourcePort),
                InetSocketAddress(InetAddress.getByName(target), targetPort))
            if (uid < 0) "" else packageManager.getPackagesForUid(uid)?.joinToString("\n").orEmpty()
        } catch (_: Exception) { "" }
    }

    private val main = Handler(Looper.getMainLooper())
    private val store by lazy { ProfileStore(this) }
    private val connectivity by lazy { getSystemService(ConnectivityManager::class.java) }
    private val costs by lazy { NetworkStore(noBackupFilesDir) }
    private val networks: PhysicalNetworks by lazy {
        PhysicalNetworks(connectivity, main) { plan, unavailable ->
            networkAvailable = plan.primary != null
            networkNotice = if (unavailable) R.string.radio_unavailable else null
            if (status == Status.ACTIVE) setUnderlyingNetworks(networks.underlying())
            notifyPolicy()
        }
    }
    private val notifying = AtomicBoolean()
    private var watching = false
    private var pendingSelection: StartRequest? = null
    private var monitoring = false
    @Volatile private var closing = false

    private val removedPackage = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            val name = intent.data?.schemeSpecificPart ?: return
            if (activeSelection?.packages?.contains(name) == true) {
                lastError = ActivationFailure("package_removed")
                close(Status.FAILED)
            }
        }
    }

    // Never enter Rust inside a network callback on the main thread. One
    // pending notification reads the latest immutable state, even during startup.
    private fun notifyPolicy() {
        if (!notifying.compareAndSet(false, true)) return
        worker.execute {
            notifying.set(false)
            if (closing || owner !== this || !NativeBridge.running()) return@execute
            val ok = runCatching { NativeBridge.networkChanged(networks.encode()) }.getOrDefault(false)
            if (!ok) main.post { if (owner === this) close(Status.FAILED) }
        }
    }

    // Called by JNI on worker threads. These methods must keep their exact names.
    fun networkPlan(): String {
        val current = costs.read()
        return networks.encode(current)
    }

    fun bindPhysical(fd: Int, generation: Long): Boolean =
        !closing && owner === this && networks.bindPhysical(fd, generation)

    fun resolveOnNetwork(host: String, generation: Long): String =
        if (closing || owner !== this) "" else networks.resolveOnNetwork(host, generation)

    fun persistMetered(epoch: Long, bytes: Long): Boolean = costs.persist(epoch, bytes, settle = false)
    fun settleMetered(epoch: Long, bytes: Long): Boolean = costs.persist(epoch, bytes, settle = true)

    override fun onCreate() {
        super.onCreate()
        owner = this
        // This system-only broadcast excludes replacements during upgrades.
        registerReceiver(removedPackage, IntentFilter(Intent.ACTION_PACKAGE_FULLY_REMOVED).apply {
            addDataScheme("package")
        })
        lastError = null
        networkAvailable = false
        networkNotice = null
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            STOP -> close(Status.STOPPED)
            START -> if (!closing) {
                if (prepare(this) != null) {
                    close(Status.DENIED)
                } else {
                    try {
                        val selection = intent.getStringExtra("profile")?.let {
                            StartRequest(ProfileSelection(it, CaptureMode.valueOf(requireNotNull(intent.getStringExtra("mode"))),
                                intent.getStringArrayExtra("packages").orEmpty().toSet()), intent.getStringExtra("revision"))
                        }
                        if (status == Status.STARTING) {
                            if (selection != null) pendingSelection = selection
                        } else if (activeSelection == null || selection != null) {
                            activate(selection)
                        }
                    } catch (_: Exception) {
                        close(Status.FAILED)
                    }
                }
            }
            else -> if (!watching) stopSelf()
        }
        return START_NOT_STICKY
    }

    private fun activate(requested: StartRequest?) {
        if (closing || owner !== this || status == Status.STARTING) return
        lastError = null
        status = Status.STARTING
        startForeground(NOTIFICATION, notification(getString(R.string.starting)))
        if (watching) {
            activatePrepared(requested)
        } else {
            worker.execute {
                val settings = runCatching { costs.read() }.getOrNull()
                main.post {
                    if (closing || owner !== this) return@post
                    try {
                        watching = true
                        networks.apply(checkNotNull(settings))
                        activatePrepared(requested)
                    } catch (_: Exception) {
                        close(Status.FAILED)
                    }
                }
            }
        }
    }

    private fun activatePrepared(requested: StartRequest?) {
        worker.execute {
            var live = activeSelection
            val original = policy
            var error = "activation_failed"
            val ok = runCatching {
                val candidate = requested?.selection ?: store.active() ?: ProfileSelection(ProfileStore.DEFAULT_ID)
                // Resolve the whole scope before releasing a working interface.
                candidate.validate()
                require(packageName !in candidate.packages)
                candidate.packages.forEach { packageManager.getApplicationInfo(it, 0) }
                val routes = store.routeSettings(candidate.id)
                if (requested?.revision != null && requested.revision != routes.revision) {
                    error = "review_changed"
                    false
                } else if (candidate == live && NativeBridge.running() && routes.revision == routeRevision) true
                else {
                    var restoring = false
                    store.activate(candidate, { next ->
                        // A rollback cannot silently apply a different saved revision.
                        val expected = if (restoring) original?.routes else routes
                        restoring = true
                        startIngress(next, expected).also { if (it) live = next }
                    }, {
                        NativeBridge.stop()
                        live = null
                    })
                }
            }.onFailure {
                if (it is android.content.pm.PackageManager.NameNotFoundException) error = "package_removed"
            }.getOrDefault(false)
            val result = live?.takeIf { !closing && NativeBridge.running() }
            main.post {
                if (closing || owner !== this) return@post
                lastError = if (ok) null else ActivationFailure(error)
                activeSelection = result
                if (result == null) {
                    close(Status.FAILED)
                } else {
                    status = Status.ACTIVE
                    setUnderlyingNetworks(networks.underlying())
                    startForeground(NOTIFICATION, notification(getString(R.string.active)))
                    if (!monitoring) monitor()
                    val next = pendingSelection
                    pendingSelection = null
                    if (next != null) activate(next)
                }
            }
        }
    }

    private fun startIngress(selection: ProfileSelection, expected: RouteSettings?): Boolean {
        if (closing || prepare(this) != null) return false
        val yaml = store.read(selection.id)
        var identity = byteArrayOf()
        try {
            if (!NativeBridge.validateProfile(yaml)) return false
            if (NativeBridge.requiresIdentity(yaml)) identity = store.identity() ?: return false
            val roots = systemTrustRoots()
            val builder = Builder()
                .setSession("PathChord")
                .setBlocking(false)
                .setUnderlyingNetworks(networks.underlying())
                .setMtu(1500)
                .addAddress("198.18.0.1", 30)
                .addAddress("fd00:7063::1", 126)
                .addRoute("0.0.0.0", 0)
                .addRoute("::", 0)
                .addDnsServer("198.18.0.2")
                .addDnsServer("fd00:7063::2")
            selection.validate()
            require(packageName !in selection.packages)
            when (selection.mode) {
                CaptureMode.ALLOW -> selection.packages.forEach { builder.addAllowedApplication(it) }
                CaptureMode.ALL, CaptureMode.DENY -> {
                    builder.addDisallowedApplication(packageName)
                    selection.packages.forEach { builder.addDisallowedApplication(it) }
                }
            }
            if (closing) return false
            val applied = expected ?: store.routeSettings(selection.id)
            val inventory = org.json.JSONObject(NativeBridge.routeInventory(yaml))
            return store.routePayload(selection.id).use { routes ->
                if (routes.revision != applied.revision || !routes.validate()) return false
                builder.establish()?.use {
                    !closing && NativeBridge.start(noBackupFilesDir.path, it.fd, this, roots, yaml,
                        identity, routes.rules, routes.ip, routes.site)
                }?.also { started ->
                    if (started) policy = AppliedPolicy(selection, applied, inventory.strings("egresses"))
                } ?: false
            }
        } finally {
            yaml.fill(0)
            identity.fill(0)
        }
    }

    private fun monitor() {
        monitoring = true
        worker.schedule({
            if (!closing) {
                val live = NativeBridge.running()
                main.post {
                    if (!closing && owner === this) {
                        if (live || status == Status.STARTING) monitor() else close(Status.FAILED)
                    }
                }
            }
        }, 1, TimeUnit.SECONDS)
    }

    override fun onRevoke() {
        main.post { close(Status.DENIED) }
    }

    override fun onDestroy() {
        close(Status.STOPPED)
        if (owner === this) owner = null
        unregisterReceiver(removedPackage)
        super.onDestroy()
    }

    private fun close(result: Status) {
        if (closing || owner !== this) return
        closing = true
        lastError = when (result) {
            Status.FAILED -> lastError ?: ActivationFailure("activation_failed")
            Status.DENIED -> ActivationFailure("denied")
            else -> null
        }
        if (watching) networks.stop()
        status = Status.STOPPING
        activeSelection = null
        networkAvailable = false
        worker.execute {
            if (watching) NativeBridge.stop()
            main.post {
                if (owner === this) {
                    status = result
                    stopForeground(STOP_FOREGROUND_REMOVE)
                    stopSelf()
                } else if (owner == null && status == Status.STOPPING) {
                    status = result
                }
            }
        }
    }

    private fun notification(message: String): Notification {
        getSystemService(NotificationManager::class.java).createNotificationChannel(
            NotificationChannel(CHANNEL, "VPN", NotificationManager.IMPORTANCE_LOW)
        )
        val stop = PendingIntent.getService(
            this, 0, Intent(this, javaClass).setAction(STOP), PendingIntent.FLAG_IMMUTABLE
        )
        val open = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE
        )
        return Notification.Builder(this, CHANNEL)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(message)
            .setSmallIcon(R.drawable.chord_mark)
            .setContentIntent(open)
            .setOngoing(true)
            .addAction(Notification.Action.Builder(null, getString(R.string.stop), stop).build())
            .build()
    }
}
