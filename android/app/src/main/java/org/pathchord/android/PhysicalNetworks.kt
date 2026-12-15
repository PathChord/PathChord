package org.pathchord.android

import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import android.os.Handler
import android.os.ParcelFileDescriptor

/**
 * Android may return the VPN itself from registerDefaultNetworkCallback.
 * Watch only non-VPN networks. All ownership changes run on the main looper;
 * Rust workers borrow immutable generation snapshots during dial and lookup.
 */
internal class PhysicalNetworks(
    private val manager: ConnectivityManager,
    private val main: Handler,
    private val changed: (NetworkPlan<Network>, Boolean) -> Unit,
) {
    private enum class Slot { DEFAULT, WIFI, CELLULAR }

    private val watchers = mutableMapOf<Slot, Watch>()
    private var settings = NetworkSettings()
    @Volatile private var plan: NetworkPlan<Network>? = null
    private var closed = false
    private var cellularFailed = false
    private var pendingWifi: Network? = null
    private var waitingForWifi = false
    private var deferredCellular: Runnable? = null

    private inner class Watch(val slot: Slot) : ConnectivityManager.NetworkCallback() {
        val selected = DefaultNetwork<Network>(null)
        var link: PhysicalLink<Network>? = null
        var blocked = false
        val current: Boolean get() = !closed && watchers[slot] === this

        override fun onAvailable(network: Network) {
            if (!current || !selected.available(network)) return
            blocked = false
            link = null
            // onCapabilitiesChanged follows onAvailable on all supported APIs.
            // Do not race capabilities by querying the service from onAvailable.
        }

        override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
            if (!current || selected.current != network) return
            val observed = describe(network, caps)
            if (link != observed) {
                link = observed
                reconcile()
            }
        }

        override fun onBlockedStatusChanged(network: Network, newBlocked: Boolean) {
            if (!current || selected.current != network || blocked == newBlocked) return
            blocked = newBlocked
            reconcile()
        }

        override fun onLost(network: Network) {
            if (!current || selected.current != network) return
            selected.lost(network)
            link = null
            reconcile()
        }
    }

    private fun describe(network: Network, caps: NetworkCapabilities): PhysicalLink<Network>? {
        if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) ||
            !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) ||
            caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return null
        val kind = when {
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "cellular"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "wifi"
            else -> "other"
        }
        return PhysicalLink(network, kind,
            !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED),
            !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_ROAMING))
    }

    private fun watch(slot: Slot) {
        if (slot in watchers) return
        val callback = Watch(slot)
        val builder = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
        when (slot) {
            Slot.DEFAULT -> Unit
            Slot.WIFI -> builder.addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
            Slot.CELLULAR -> {
                builder.addTransportType(NetworkCapabilities.TRANSPORT_CELLULAR)
                // Roaming is mutable and cannot be requested on every API.
                // Check actual capabilities before admission, DNS and binding.
            }
        }
        val request = builder.build()
        watchers[slot] = callback
        try {
            when {
                slot == Slot.CELLULAR -> manager.requestNetwork(request, callback, main)
                Build.VERSION.SDK_INT >= 31 -> manager.registerBestMatchingNetworkCallback(request, callback, main)
                slot == Slot.WIFI -> manager.registerNetworkCallback(request, callback, main)
                else -> manager.requestNetwork(request, callback, main)
            }
        } catch (e: Exception) {
            watchers.remove(slot)
            if (slot != Slot.CELLULAR) throw e
            cellularFailed = true
        }
    }

    private fun release(slot: Slot) {
        val callback = watchers.remove(slot) ?: return
        manager.unregisterNetworkCallback(callback)
    }

    private fun current(slot: Slot) = watchers[slot]?.takeUnless { it.blocked }?.link

    fun apply(next: NetworkSettings) {
        if (closed) return
        val prior = settings.policy
        settings = next
        cellularFailed = false
        if (next.policy.mode == NetworkMode.SYSTEM) {
            release(Slot.CELLULAR)
            release(Slot.WIFI)
            watch(Slot.DEFAULT)
        } else {
            release(Slot.DEFAULT)
            watch(Slot.WIFI)
        }
        // Seed startup from the physical default before the first callback.
        val active = manager.activeNetwork
        val initial = active?.let { manager.getNetworkCapabilities(it) }?.let { describe(active, it) }
        if (initial != null) {
            val slot = when {
                next.policy.mode == NetworkMode.SYSTEM -> Slot.DEFAULT
                initial.kind == "wifi" -> Slot.WIFI
                else -> null
            }
            slot?.let { watchers[it] }?.takeIf { it.selected.current == null }?.let {
                it.selected.available(active)
                it.link = initial
            }
        }
        // A passive Wi-Fi registration may discover a usable network after
        // startup. Avoid a speculative cellular request during that window.
        if (next.policy.mode == NetworkMode.COLD && prior.mode != NetworkMode.COLD && current(Slot.WIFI) == null) {
            waitingForWifi = true
            deferredCellular = Runnable {
                waitingForWifi = false
                reconcile()
            }.also { main.postDelayed(it, 1000) }
        }
        reconcile()
    }

    private fun reconcile() {
        if (closed) return
        val policy = settings.policy
        val wifi = current(Slot.WIFI)?.takeIf { it.kind == "wifi" && (!it.roaming || policy.allowRoaming) }
        val standby = policy.mode == NetworkMode.COLD || policy.mode == NetworkMode.HOT
        if (wifi != null || !standby) {
            deferredCellular?.let(main::removeCallbacks)
            waitingForWifi = false
        }
        val returning = wifi != null && standby && plan?.primary?.link?.kind == "cellular" &&
            current(Slot.CELLULAR)?.let { !it.roaming || policy.allowRoaming } == true
        if (returning && pendingWifi != wifi?.network) {
            pendingWifi = wifi?.network
            val token = pendingWifi
            main.postDelayed({
                if (pendingWifi == token && !closed) {
                    pendingWifi = null
                    publish()
                }
            }, 1000)
        } else if (!returning) {
            pendingWifi = null
        }
        publish()
    }

    private fun publish() {
        val policy = settings.policy
        val wifi = current(Slot.WIFI)?.takeIf {
            it.kind == "wifi" && (!it.roaming || policy.allowRoaming) && pendingWifi == null
        }
        if (policy.needsCellular(wifi != null) && !waitingForWifi) {
            if (!cellularFailed) watch(Slot.CELLULAR)
        } else {
            release(Slot.CELLULAR)
        }
        val mobile = current(Slot.CELLULAR)?.takeIf { it.kind == "cellular" }
        val next = NetworkPlan.select(plan, settings, current(Slot.DEFAULT), wifi, mobile)
        if (next === plan) return
        plan = next
        changed(next, cellularFailed)
    }

    fun stop() {
        closed = true
        plan = null
        deferredCellular?.let(main::removeCallbacks)
        watchers.keys.toList().forEach(::release)
    }

    fun underlying(): Array<Network> = plan?.bindings.orEmpty().map { it.link.network }.toTypedArray()
    fun encode(current: NetworkSettings? = null): String {
        val snapshot = plan ?: return ""
        if (current == null) return snapshot.encode()
        check(current.epoch == snapshot.settings.epoch)
        return snapshot.copy(settings = snapshot.settings.copy(used = current.used)).encode()
    }

    // A callback can be queued while another thread is resolving or binding.
    // Recheck both the current OS classification and the local generation.
    private fun binding(id: Long): PhysicalLink<Network>? = runCatching {
        val link = plan?.resolve(id) ?: return null
        val caps = manager.getNetworkCapabilities(link.network) ?: return null
        link.takeIf { describe(link.network, caps) == link && plan?.resolve(id) == link }
    }.getOrNull()

    fun bindPhysical(fd: Int, id: Long): Boolean {
        val link = binding(id) ?: return false
        return runCatching {
            ParcelFileDescriptor.fromFd(fd).use { duplicate ->
                link.network.bindSocket(duplicate.fileDescriptor)
            }
            binding(id) == link
        }.getOrDefault(false)
    }

    fun resolveOnNetwork(host: String, id: Long): String {
        val link = binding(id) ?: return ""
        return runCatching {
            val addresses = link.network.getAllByName(host).take(32).mapNotNull { it.hostAddress }
            if (binding(id) == link) addresses.joinToString(",") else ""
        }.getOrDefault("")
    }
}
