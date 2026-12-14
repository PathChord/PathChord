package org.pathchord.android

import android.app.Application
import android.content.Intent
import android.net.Uri
import android.provider.OpenableColumns
import androidx.annotation.StringRes
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import org.pathchord.android.IngressVpnService.Status

internal data class AppInfo(val id: String, val name: String)

internal class ClientModel(private val app: Application) : AndroidViewModel(app) {
    private val store = ProfileStore(app)
    var profiles by mutableStateOf<List<ProfileInfo>>(emptyList())
        private set
    var candidate by mutableStateOf<ProfileSelection?>(null)
    var pendingConsent: ProfileSelection? = null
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
    var activationError by mutableStateOf(false)
        private set
    var snapshot by mutableStateOf<Snapshot?>(null)
        private set
    var busy by mutableStateOf(false)
        private set
    var message by mutableStateOf<Int?>(null)

    init {
        action(R.string.load_failed) {
            val (available, previous) = withContext(Dispatchers.IO) { store.profiles() to store.active() }
            profiles = available
            candidate = IngressVpnService.activeSelection ?: previous ?: ProfileSelection(ProfileStore.DEFAULT_ID)
            fingerprint = withContext(Dispatchers.IO) { store.fingerprint() }
            identityReadable = true
        }
    }

    // Called by a single repeatOnLifecycle collector. Do not retain the activity,
    // queue observations or treat the previously selected profile as live.
    suspend fun observe() {
        while (true) {
            status = IngressVpnService.status
            active = IngressVpnService.activeSelection.takeIf { status == Status.ACTIVE }
            network = IngressVpnService.networkAvailable
            activationError = IngressVpnService.lastError != null
            snapshot = if (status == Status.ACTIVE) {
                val sample = withContext(Dispatchers.IO) {
                    runCatching { Snapshot.decode(NativeBridge.manage("""{"op":"snapshot"}""")) }.getOrNull()
                }
                sample.takeIf {
                    IngressVpnService.status == Status.ACTIVE && active == IngressVpnService.activeSelection
                }
            } else null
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
