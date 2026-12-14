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
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import android.net.VpnService
import android.os.Handler
import android.os.Looper
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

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
        @Volatile internal var networkAvailable = false
            private set
        @Volatile internal var lastError: String? = null
            private set

        internal fun start(context: Context, selection: ProfileSelection) {
            selection.validate()
            context.startForegroundService(Intent(context, IngressVpnService::class.java)
                .setAction(START)
                .putExtra("profile", selection.id)
                .putExtra("mode", selection.mode.name)
                .putExtra("packages", selection.packages.toTypedArray()))
        }

        internal fun stop(context: Context) {
            context.startService(Intent(context, IngressVpnService::class.java).setAction(STOP))
        }
    }

    enum class Status { STOPPED, STARTING, ACTIVE, STOPPING, DENIED, FAILED }

    private val main = Handler(Looper.getMainLooper())
    private val store by lazy { ProfileStore(this) }
    private val connectivity by lazy { getSystemService(ConnectivityManager::class.java) }
    private lateinit var networks: DefaultNetwork<Network>
    private var watching = false
    private var pendingNetwork = false
    private var pendingSelection: ProfileSelection? = null
    private var monitoring = false
    @Volatile private var closing = false

    private val removedPackage = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            val name = intent.data?.schemeSpecificPart ?: return
            if (activeSelection?.packages?.contains(name) == true) {
                lastError = "package_removed"
                close(Status.FAILED)
            }
        }
    }

    private val callback = object : ConnectivityManager.NetworkCallback() {
        override fun onLost(network: Network) {
            if (closing || owner !== this@IngressVpnService) return
            networks.lost(network)
            networkAvailable = networks.current != null
        }

        override fun onAvailable(network: Network) {
            if (closing || owner !== this@IngressVpnService || !networks.available(network)) return
            networkAvailable = true
            val generation = networks.generation
            main.postDelayed({
                if (!closing && owner === this@IngressVpnService && networks.generation == generation) {
                    // New sockets must use the new default. Drain the old runtime
                    // before starting a new Session, even after a brief outage.
                    if (status == Status.STARTING) pendingNetwork = true
                    else activeSelection?.let { activate(it, reconnect = true) }
                }
            }, 500)
        }
    }

    override fun onCreate() {
        super.onCreate()
        owner = this
        // This system-only broadcast excludes replacements during upgrades.
        registerReceiver(removedPackage, IntentFilter(Intent.ACTION_PACKAGE_FULLY_REMOVED).apply {
            addDataScheme("package")
        })
        lastError = null
        networks = DefaultNetwork(connectivity.activeNetwork)
        networkAvailable = networks.current != null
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
                            ProfileSelection(it, CaptureMode.valueOf(requireNotNull(intent.getStringExtra("mode"))),
                                intent.getStringArrayExtra("packages").orEmpty().toSet())
                        }
                        if (!watching) {
                            // The default callback can follow our own VPN and miss
                            // physical handoffs. Ask Android for one non-VPN network.
                            val request = NetworkRequest.Builder()
                                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                                .build()
                            if (Build.VERSION.SDK_INT >= 31) {
                                connectivity.registerBestMatchingNetworkCallback(request, callback, main)
                            } else {
                                connectivity.requestNetwork(request, callback, main)
                            }
                            watching = true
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

    private fun activate(requested: ProfileSelection?, reconnect: Boolean = false) {
        if (closing || owner !== this || status == Status.STARTING) return
        status = Status.STARTING
        startForeground(NOTIFICATION, notification(getString(R.string.starting)))
        worker.execute {
            var live = activeSelection
            val ok = runCatching {
                val candidate = requested ?: store.active() ?: ProfileSelection(ProfileStore.DEFAULT_ID)
                // Resolve the whole scope before releasing a working interface.
                candidate.validate()
                require(packageName !in candidate.packages)
                candidate.packages.forEach { packageManager.getApplicationInfo(it, 0) }
                if (!reconnect && candidate == live && NativeBridge.running()) true
                else store.activate(candidate, { next ->
                    startIngress(next).also { if (it) live = next }
                }, {
                    NativeBridge.stop()
                    live = null
                })
            }.getOrDefault(false)
            val result = live?.takeIf { !closing && NativeBridge.running() }
            main.post {
                if (closing || owner !== this) return@post
                if (!ok) lastError = "activation_failed"
                else if (!reconnect) lastError = null
                activeSelection = result
                if (result == null) {
                    close(Status.FAILED)
                } else {
                    status = Status.ACTIVE
                    startForeground(NOTIFICATION, notification(getString(R.string.active)))
                    if (!monitoring) monitor()
                    val next = pendingSelection
                    pendingSelection = null
                    if (next != null) {
                        pendingNetwork = false
                        activate(next)
                    } else if (pendingNetwork) {
                        pendingNetwork = false
                        if (networkAvailable) activate(result, reconnect = true)
                    }
                }
            }
        }
    }

    private fun startIngress(selection: ProfileSelection): Boolean {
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
            return builder.establish()?.use {
                !closing && NativeBridge.start(noBackupFilesDir.path, it.fd, this, roots, yaml, identity)
            } ?: false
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
        if (watching) connectivity.unregisterNetworkCallback(callback)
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
            .setSmallIcon(android.R.drawable.stat_sys_warning)
            .setContentIntent(open)
            .setOngoing(true)
            .addAction(Notification.Action.Builder(null, getString(R.string.stop), stop).build())
            .build()
    }
}
