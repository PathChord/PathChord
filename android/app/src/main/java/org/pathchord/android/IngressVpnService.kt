package org.pathchord.android

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Handler
import android.os.Looper
import java.io.File
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

class IngressVpnService : VpnService() {
    companion object {
        const val START = "org.pathchord.android.START"
        const val STOP = "org.pathchord.android.STOP"
        private const val CHANNEL = "vpn"
        private const val NOTIFICATION = 1

        // A single queue also serializes cleanup against the next service instance.
        private val worker = Executors.newSingleThreadScheduledExecutor()
        @Volatile internal var owner: IngressVpnService? = null
            private set
        @Volatile internal var status = Status.STOPPED
            private set
    }

    enum class Status { STOPPED, STARTING, ACTIVE, STOPPING, DENIED, FAILED }

    private val main = Handler(Looper.getMainLooper())
    private var nativeReady = false // Accessed on the serialized worker.
    private var started = false
    @Volatile private var closing = false

    override fun onCreate() {
        super.onCreate()
        owner = this
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == STOP) {
            close(Status.STOPPED)
        } else if (intent?.action != START) {
            if (!started) stopSelf()
        } else if (!started && !closing) {
            if (prepare(this) != null) {
                close(Status.DENIED)
                return START_NOT_STICKY
            }
            started = true
            status = Status.STARTING
            try {
                startForeground(NOTIFICATION, notification(getString(R.string.starting)))
                worker.execute {
                    val active = runCatching { startIngress() }.getOrDefault(false)
                    main.post {
                        if (closing) return@post
                        if (active) {
                            status = Status.ACTIVE
                            startForeground(NOTIFICATION, notification(getString(R.string.active)))
                            monitor()
                        } else {
                            close(Status.FAILED)
                        }
                    }
                }
            } catch (_: SecurityException) {
                close(Status.DENIED)
            }
        }
        return START_NOT_STICKY
    }

    private fun startIngress(): Boolean {
        check(NativeBridge.version() == 1)
        nativeReady = true
        val root = noBackupFilesDir
        val config = File(root, "config/ingress.yaml")
        if (!config.exists()) {
            val tmp = File.createTempFile("profile", ".tmp", root)
            try {
                assets.open("ingress-tun.yaml").use { src ->
                    tmp.outputStream().use { src.copyTo(it) }
                }
                config.parentFile!!.mkdirs()
                check(tmp.renameTo(config))
            } finally {
                tmp.delete()
            }
        }
        if (!NativeBridge.preflight(root.path)) return false
        val roots = systemTrustRoots()
        if (closing || prepare(this) != null) return false
        // The debug profile is fixed. Native preflight rejects incompatible listeners.
        return Builder()
            .setSession("PathChord")
            .setBlocking(false)
            .setMtu(1500)
            .addAddress("198.18.0.1", 30)
            .addAddress("fd00:7063::1", 126)
            .addRoute("0.0.0.0", 0)
            .addRoute("::", 0)
            .addDnsServer("198.18.0.2")
            .addDnsServer("fd00:7063::2")
            .addDisallowedApplication(packageName)
            .establish()?.use {
                !closing && NativeBridge.start(root.path, it.fd, this, roots)
            } ?: false
    }

    private fun monitor() {
        worker.schedule({
            if (!closing) {
                val live = NativeBridge.running()
                main.post {
                    if (!closing) {
                        if (live) monitor() else close(Status.FAILED)
                    }
                }
            }
        }, 1, TimeUnit.SECONDS)
    }

    override fun onRevoke() {
        // Android may deliver this callback on a Binder thread.
        main.post { close(Status.DENIED) }
    }

    override fun onDestroy() {
        close(Status.STOPPED)
        owner = null
        super.onDestroy()
    }

    private fun close(result: Status) {
        if (closing || owner !== this) return
        closing = true
        status = Status.STOPPING
        worker.execute {
            if (nativeReady) NativeBridge.stop()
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
