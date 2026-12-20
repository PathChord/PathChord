package org.pathchord.android

import android.app.Application
import android.content.Intent
import android.net.Uri
import android.os.SystemClock
import android.provider.OpenableColumns
import androidx.annotation.StringRes
import androidx.compose.runtime.snapshotFlow
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import org.pathchord.android.IngressVpnService.Status

internal data class AppInfo(val id: String, val name: String)

internal data class PageStatistics(val snapshot: Snapshot? = null, val usage: Usage? = null)

internal inline fun Page.readStatistics(snapshot: () -> Snapshot?, usage: () -> Usage?): PageStatistics? =
    when (this) {
        Page.OVERVIEW, Page.NODES, Page.ROUTES -> PageStatistics(snapshot = snapshot())
        Page.DATA -> PageStatistics(usage = usage())
        Page.APPS, Page.PROFILES, Page.SETTINGS -> null
    }

internal class ClientModel(private val app: Application) : AndroidViewModel(app) {
    private val store = ProfileStore(app)
    private val networkStore = NetworkStore(app.noBackupFilesDir)
    var settings by mutableStateOf<NetworkSettings?>(null)
        private set
    var networkDraft by mutableStateOf(NetworkPolicy())
    var limitText by mutableStateOf("")
    var usage by mutableStateOf<Usage?>(null)
        private set
    var networkNotice by mutableStateOf<Int?>(null)
        private set
    var profiles by mutableStateOf<List<ProfileInfo>>(emptyList())
        private set
    var candidate by mutableStateOf<ProfileSelection?>(null)
    var pendingConsent: ActivationPlan? = null
    var review by mutableStateOf<ActivationPlan?>(null)
    var ruleDraft by mutableStateOf<RuleDraft?>(null)
    var applied by mutableStateOf<AppliedPolicy?>(null)
        private set
    var fingerprint by mutableStateOf<String?>(null)
        private set
    var identityReadable by mutableStateOf(false)
        private set
    var apps by mutableStateOf<List<AppInfo>>(emptyList())
        private set
    var status by mutableStateOf(Status.STOPPED)
        private set
    var active by mutableStateOf<ProfileSelection?>(null)
        private set
    var network by mutableStateOf(false)
        private set
    var activationError by mutableStateOf<ActivationFailure?>(null)
        private set
    var snapshot by mutableStateOf<Snapshot?>(null)
        private set
    var traffic by mutableStateOf<TrafficHistory?>(null)
        private set
    // The two Overview layouts have different lazy-list owners. Remember the
    // last active control across Activity recreation, only for this UI session.
    var restoreVpnFocus = false
    // Keep the delivery receipt through Activity recreation and page changes.
    private var announcedFailure: ActivationFailure? = null

    fun consumeFailure(failure: ActivationFailure): Boolean {
        if (failure !== activationError || failure === announcedFailure) return false
        announcedFailure = failure
        return true
    }

    var busy by mutableStateOf(false)
        private set
    var message by mutableStateOf<Int?>(null)

    private var routeProfile by mutableStateOf<String?>(null)
    private var routeSettings by mutableStateOf(RouteSettings())
    private var runtimeRevision by mutableStateOf("")
    private var inventoryNodes by mutableStateOf<List<String>>(emptyList())
    var routeEgresses by mutableStateOf<List<String>>(emptyList())
        private set
    val rules get() = routeSettings.rules
    val routesReady get() = routeProfile != null && routeProfile == candidate?.id
    val routesPending get() = routesReady && routeProfile == active?.id &&
        runtimeRevision != routeSettings.revision
    val geoIpReady get() = routeSettings.ip.isNotEmpty()
    val geoSiteReady get() = routeSettings.site.isNotEmpty()
    val routeHits get() = snapshot?.routeHits.orEmpty()
    val routeMisses get() = snapshot?.routeMisses ?: 0L
    val routeNodes: List<String> get() {
        if (routeProfile != active?.id) return inventoryNodes
        val live = snapshot?.nodes.orEmpty().filter { it.protocol != "direct" }.map { it.id }
        return (inventoryNodes + live).distinct()
    }

    private suspend fun loadRoutes(id: String) {
        if (id != routeProfile) routeProfile = null
        val (stored, inventory) = withContext(Dispatchers.IO) {
            val yaml = store.read(id)
            try {
                store.routeSettings(id) to JSONObject(NativeBridge.routeInventory(yaml))
            } finally { yaml.fill(0) }
        }
        if (candidate?.id != id) return
        inventoryNodes = inventory.strings("nodes")
        routeEgresses = inventory.strings("egresses")
        routeSettings = stored
        routeProfile = id
    }

    fun saveRules(next: List<DeviceRule>) = action(R.string.routes_invalid) {
        val id = checkNotNull(routeProfile)
        check(id == candidate?.id)
        withContext(Dispatchers.IO) { store.saveRules(id, next) }
        loadRoutes(id)
    }

    fun importGeo(uri: Uri, site: Boolean) = action(R.string.routes_geo_invalid) {
        val id = checkNotNull(routeProfile)
        check(id == candidate?.id)
        withContext(Dispatchers.IO) {
            checkNotNull(app.contentResolver.openInputStream(uri)).use { store.importGeo(id, site, it) }
        }
        loadRoutes(id)
        message = R.string.routes_saved
    }

    init {
        viewModelScope.launch {
            snapshotFlow { candidate?.id }.collectLatest { id ->
                if (id != null) {
                    try { loadRoutes(id) }
                    catch (e: CancellationException) { throw e }
                    catch (_: Exception) { message = R.string.routes_invalid }
                }
            }
        }
        action(R.string.load_failed) {
            val networkSettings = withContext(Dispatchers.IO) { networkStore.read() }
            settings = networkSettings
            networkDraft = networkSettings.policy
            limitText = networkDraft.limit?.toString().orEmpty()
            val (available, previous) = withContext(Dispatchers.IO) { store.profiles() to store.active() }
            profiles = available
            candidate = IngressVpnService.activeSelection ?: previous ?: ProfileSelection(ProfileStore.DEFAULT_ID)
            fingerprint = withContext(Dispatchers.IO) { store.fingerprint() }
            identityReadable = true
        }
    }

    // Called by a single repeatOnLifecycle collector. Do not retain the activity,
    // queue observations or treat the previously selected profile as live.
    suspend fun observe(page: Page) {
        traffic = null
        var previousOwner: IngressVpnService? = null
        var previousSelection: ProfileSelection? = null
        while (true) {
            val wasLive = status == Status.ACTIVE
            status = IngressVpnService.status
            networkNotice = IngressVpnService.networkNotice
            if (wasLive && status != Status.ACTIVE) {
                withContext(Dispatchers.IO) { runCatching { networkStore.read() }.getOrNull() }
                    ?.let { settings = it }
            }
            active = IngressVpnService.activeSelection.takeIf { status == Status.ACTIVE }
            network = IngressVpnService.networkAvailable
            activationError = IngressVpnService.lastError.takeIf {
                status == Status.ACTIVE || status == Status.FAILED || status == Status.DENIED
            }
            applied = IngressVpnService.appliedPolicy
            val owner = IngressVpnService.owner
            runtimeRevision = owner?.routeRevision.orEmpty()
            val sample = if (status == Status.ACTIVE && owner != null) {
                page.readStatistics(
                    snapshot = {
                        withContext(Dispatchers.IO) {
                            runCatching { Snapshot.decode(NativeBridge.manage("""{"op":"snapshot"}""")) }.getOrNull()
                        }
                    },
                    usage = {
                        withContext(Dispatchers.IO) {
                            runCatching { Usage.decode(NativeBridge.networkUsage()) }.getOrNull()
                        }
                    },
                ).takeIf {
                    IngressVpnService.owner === owner && IngressVpnService.status == Status.ACTIVE &&
                        active == IngressVpnService.activeSelection
                }
            } else null
            snapshot = sample?.snapshot
            usage = sample?.usage
            traffic = sample?.snapshot?.takeIf { page == Page.OVERVIEW }?.let { counters ->
                val time = SystemClock.elapsedRealtime()
                traffic?.takeIf { owner === previousOwner && active == previousSelection }
                    ?.sample(time, counters.sent, counters.received)
                    ?: TrafficHistory(time, counters.sent, counters.received)
            }
            previousOwner = owner
            previousSelection = active
            delay(1000)
        }
    }

    private fun action(@StringRes failure: Int, work: suspend () -> Unit) {
        if (busy) return
        busy = true
        message = null
        viewModelScope.launch {
            try {
                work()
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                // Exceptions can include a provider URL, credential or a private filesystem path.
                message = failure
            } finally {
                busy = false
            }
        }
    }

    // Use the live service and persisted revision at both boundaries. The observation
    // loop may be suspended during the system permission dialog.
    fun requestActivation(selection: ProfileSelection, launch: (ActivationPlan) -> Unit) =
        checkActivation(selection, null, launch)

    fun recheck(plan: ActivationPlan, launch: (ActivationPlan) -> Unit) =
        checkActivation(plan.selection, plan, launch)

    private fun checkActivation(
        requested: ProfileSelection, reviewed: ActivationPlan?, launch: (ActivationPlan) -> Unit,
    ) = action(R.string.activation_failed) {
        val selection = candidate ?: return@action
        val routes = withContext(Dispatchers.IO) { store.routeSettings(selection.id) }
        if (selection != candidate || IngressVpnService.status in
            listOf(Status.STARTING, Status.STOPPING)) {
            review = null
            message = R.string.review_changed
            return@action
        }
        val activePolicy = IngressVpnService.appliedPolicy
        val current = ActivationPlan(activePolicy, selection.copy(packages = selection.packages.toSet()), routes)
        val needsReview = if (reviewed == null) {
            activePolicy != null || requested != selection
        } else !reviewed.stillCurrent(activePolicy, selection, routes.revision)
        if (needsReview) {
            review = current
            if (reviewed != null) message = R.string.review_changed
        } else {
            review = null
            launch(current)
        }
    }

    fun setNetworkPolicy(policy: NetworkPolicy) = action(R.string.policy_failed) {
        policy.validate()
        val result = withContext(Dispatchers.IO) { networkStore.update(policy) }
        settings = result
        networkDraft = policy
        limitText = policy.limit?.toString().orEmpty()
        IngressVpnService.applyNetworkSettings(result)
        message = R.string.policy_applied
    }

    fun resetUsage() = action(R.string.policy_failed) {
        val result = withContext(Dispatchers.IO) { networkStore.reset() }
        settings = result
        IngressVpnService.applyNetworkSettings(result)
        message = R.string.usage_reset
    }

    var editingProfile by mutableStateOf<EditorSource?>(null)
        private set

    fun editProfile(info: ProfileInfo) = action(R.string.import_failed) {
        editingProfile = withContext(Dispatchers.IO) {
            val bytes = store.read(info.id)
            try { EditorSource(info, bytes.decodeToString()) } finally { bytes.fill(0) }
        }
    }

    fun closeEditor() { if (!busy) editingProfile = null }

    fun saveCopy(source: EditorSource, name: String, yaml: String) = action(R.string.import_failed) {
        check(source === editingProfile)
        val (added, available) = withContext(Dispatchers.IO) {
            val bytes = yaml.toByteArray()
            try { store.importProfile(name, bytes, source.info.id) to store.profiles() }
            finally { bytes.fill(0) }
        }
        profiles = available
        candidate = candidate?.copy(id = added.id) ?: ProfileSelection(added.id)
        editingProfile = null
        message = R.string.import_ok
    }

    fun importProfile(uri: Uri) = action(R.string.import_failed) {
        val (added, available) = withContext(Dispatchers.IO) {
            val resolver = app.contentResolver
            val label = resolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)
                ?.use { if (it.moveToFirst()) it.getString(0) else null }
                ?.substringBeforeLast('.')?.take(128)?.ifBlank { null } ?: app.getString(R.string.profile)
            val profile = checkNotNull(resolver.openInputStream(uri)).use { store.importProfile(label, it) }
            profile to store.profiles()
        }
        profiles = available
        candidate = candidate?.copy(id = added.id) ?: ProfileSelection(added.id)
        message = R.string.import_ok
    }

    var pairingRequest by mutableStateOf<String?>(null)
        private set
    var pairingCard by mutableStateOf<ConnectionCard?>(null)
        private set

    fun showPairing() = action(R.string.identity_failed) {
        val key = fingerprint ?: withContext(Dispatchers.IO) { store.createIdentity() }.also { fingerprint = it }
        pairingRequest = withContext(Dispatchers.IO) {
            val request = JSONObject().put("kind", "request").put("v", 1)
                .put("ingressId", store.pairingId()).put("publicKey", key)
            NativeBridge.pairingDocument(request.toString().toByteArray()).also { check(it.isNotEmpty()) }
        }
    }

    fun dismissPairing() {
        if (busy) return
        if (pairingCard != null) pairingCard = null else pairingRequest = null
    }

    fun exportRequest(uri: Uri) = action(R.string.pair_export_failed) {
        val publicRequest = checkNotNull(pairingRequest).toByteArray()
        withContext(Dispatchers.IO) {
            checkNotNull(app.contentResolver.openOutputStream(uri, "wt")).use { it.write(publicRequest) }
        }
        message = R.string.pair_exported
    }

    fun importCard(uri: Uri) = previewCard {
        checkNotNull(app.contentResolver.openInputStream(uri)).use { store.readCard(it) }
    }

    fun previewCard(load: () -> ConnectionCard) = action(R.string.pair_invalid) {
        pairingCard = withContext(Dispatchers.IO) { load() }
    }

    fun updateExchange(card: ConnectionCard) = action(R.string.pair_exchange_error) {
        check(card == pairingCard)
        val request = checkNotNull(pairingRequest)
        val invitation = checkNotNull(card.invitation)
        try {
            val next = withContext(Dispatchers.IO) {
                store.verifyPins(card)
                invitation.update(request)
            }
            pairingCard = card.copy(invitation = next)
        } catch (_: PinConflict) {
            message = R.string.pair_conflict
        }
    }

    fun confirmCard(card: ConnectionCard) = action(R.string.pair_invalid) {
        check(card == pairingCard && pairingRequest != null)
        check(card.invitation == null || card.invitation.state == "approved")
        try {
            val (added, available) = withContext(Dispatchers.IO) {
                store.importCard(card) to store.profiles()
            }
            profiles = available
            candidate = candidate?.copy(id = added.id) ?: ProfileSelection(added.id)
            pairingRequest = null
            pairingCard = null
            message = R.string.pair_saved
        } catch (_: PinConflict) {
            message = R.string.pair_conflict
        }
    }

    fun createIdentity() = action(R.string.identity_failed) {
        fingerprint = withContext(Dispatchers.IO) { store.createIdentity() }
    }

    fun command(action: Action, generation: Long, id: String? = null) = action(R.string.command_failed) {
        val result = withContext(Dispatchers.IO) {
            JSONObject(NativeBridge.manage(request(action, generation, id)))
        }
        message = when {
            result.getBoolean("ok") -> R.string.command_ok
            result.optString("error") == "PROBE_UNAVAILABLE" -> R.string.no_probe
            else -> R.string.command_failed
        }
    }

    suspend fun loadApps() {
        apps = withContext(Dispatchers.IO) {
            val launcher = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
            val manager = app.packageManager
            manager.queryIntentActivities(launcher, 0)
                .filter { it.activityInfo.packageName != app.packageName }
                .distinctBy { it.activityInfo.packageName }
                .map { AppInfo(it.activityInfo.packageName, it.loadLabel(manager).toString()) }
                .sortedBy { it.name.lowercase() }
        }
    }
}
