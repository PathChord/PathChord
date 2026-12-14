package org.pathchord.android

import android.Manifest
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import kotlinx.coroutines.launch

class MainActivity : ComponentActivity() {
    private val client by viewModels<ClientModel>()
    private val pickProfile = registerForActivityResult(ActivityResultContracts.OpenDocument()) {
        it?.let(client::importProfile)
    }
    private val notification = registerForActivityResult(ActivityResultContracts.RequestPermission()) {}
    private val vpnPermission = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        val pending = client.pendingConsent
        client.pendingConsent = null
        if (it.resultCode == RESULT_OK && pending != null) {
            start(pending)
        } else {
            client.message = R.string.denied
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) { client.observe() }
        }
        setContent {
            ClientScreen(
                client,
                onImport = { pickProfile.launch(arrayOf("*/*")) },
                onStart = { selection ->
                    val consent = VpnService.prepare(this)
                    if (consent == null) {
                        start(selection)
                    } else {
                        client.pendingConsent = selection
                        vpnPermission.launch(consent)
                    }
                },
                onStop = { IngressVpnService.stop(this) },
            )
        }
    }

    private fun start(selection: ProfileSelection) {
        if (Build.VERSION.SDK_INT >= 33 && IngressVpnService.status != IngressVpnService.Status.ACTIVE) {
            notification.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
        try {
            IngressVpnService.start(this, selection)
        } catch (_: RuntimeException) {
            client.message = R.string.activation_failed
        }
    }
}
