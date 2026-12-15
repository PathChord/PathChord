package org.pathchord.android

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject

@Composable
internal fun PairingDialog(model: ClientModel) {
    val request = model.pairingRequest ?: return
    val card = model.pairingCard
    var verified by remember(card?.json) { mutableStateOf(false) }
    var manual by remember { mutableStateOf(false) }
    val back = {
        if (card == null && manual) manual = false else model.dismissPairing()
    }
    AlertDialog(
        onDismissRequest = back,
        title = { Text(stringResource(if (card != null) R.string.pair_verify else R.string.pair_title)) },
        text = {
            key(card, manual) {
                Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    if (card != null) {
                        Text(card.id, style = MaterialTheme.typography.titleMedium)
                        Text(card.endpoints.joinToString("\n"))
                        SelectionContainer { Text(card.fingerprint, fontFamily = FontFamily.Monospace) }
                        card.invitation?.let { exchange ->
                            Text(stringResource(R.string.pair_exchange_origin, exchange.origin))
                            val label = when (exchange.state) {
                                "pending" -> R.string.pair_pending
                                "approved" -> R.string.pair_approved
                                "expired" -> R.string.pair_expired
                                "rejected" -> R.string.pair_rejected
                                "cancelled" -> R.string.pair_cancelled
                                else -> R.string.pair_exchange_intro
                            }
                            Text(stringResource(label))
                            if (exchange.state == "pending") {
                                Text(java.text.DateFormat.getDateTimeInstance().format(java.util.Date(checkNotNull(exchange.expiresAtMs))))
                            }
                        }
                        Text(stringResource(R.string.pair_scope))
                        Row {
                            Checkbox(verified, { verified = it }, enabled = !model.busy && card.invitation?.state == null,
                                modifier = Modifier.testTag("pair-verified"))
                            Text(stringResource(R.string.pair_independent))
                        }
                    } else if (manual) {
                        ManualCard(model)
                    } else {
                        PairingOptions(model, request) { manual = true }
                    }
                }
            }
        },
        confirmButton = {
            if (card != null) {
                val invite = card.invitation
                val save = invite == null || invite.state == "approved"
                if (save || invite?.state == null || invite.state == "pending") {
                    Button(
                        onClick = { if (save) model.confirmCard(card) else model.updateExchange(card) },
                        enabled = (verified || invite?.state != null) && !model.busy,
                        modifier = Modifier.testTag("pair-confirm"),
                    ) {
                        Text(stringResource(when {
                            save -> R.string.pair_save
                            invite?.state == "pending" -> R.string.pair_refresh
                            else -> R.string.pair_submit
                        }))
                    }
                }
            }
        },
        dismissButton = {
            Column {
                model.message?.let { Text(stringResource(it), color = MaterialTheme.colorScheme.primary) }
                TextButton(onClick = back, enabled = !model.busy) { Text(stringResource(android.R.string.cancel)) }
            }
        },
    )
}

@Composable
private fun PairingOptions(model: ClientModel, request: String, manual: () -> Unit) {
    val resolver = LocalContext.current.contentResolver
    val photograph = rememberLauncherForActivityResult(ActivityResultContracts.TakePicturePreview()) { bitmap ->
        if (bitmap == null) model.message = R.string.pair_camera_failed
        else model.previewCard { ConnectionCard.parse(readQr(bitmap)) }
    }
    val image = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) model.previewCard { ConnectionCard.parse(readQrFile(resolver, uri)) }
    }
    val file = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        uri?.let(model::importCard)
    }
    val save = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/json")) { uri ->
        uri?.let(model::exportRequest)
    }
    val qr by produceState<android.graphics.Bitmap?>(null, request) {
        value = withContext(Dispatchers.Default) { requestQr(request) }
    }
    Text(stringResource(R.string.pair_share))
    qr?.let { Image(it.asImageBitmap(), stringResource(R.string.pair_request), Modifier.fillMaxWidth().aspectRatio(1f)) }
    SelectionContainer {
        val data = remember(request) { JSONObject(request) }
        Text(data.getString("ingressId") + "\n" + data.getString("publicKey"), fontFamily = FontFamily.Monospace)
    }
    @Composable fun option(label: Int, click: () -> Unit) {
        OutlinedButton(
            onClick = {
                try { click() }
                catch (_: RuntimeException) { model.message = R.string.pair_camera_failed }
            },
            modifier = Modifier.fillMaxWidth(), enabled = !model.busy,
        ) { Text(stringResource(label)) }
    }
    option(R.string.pair_export) { save.launch("pathchord-request.json") }
    Text(stringResource(R.string.pair_import), style = MaterialTheme.typography.titleMedium)
    option(R.string.pair_scan) { photograph.launch(null) }
    option(R.string.pair_image) { image.launch(arrayOf("image/*")) }
    option(R.string.pair_file) { file.launch(arrayOf("*/*")) }
    option(R.string.pair_manual, manual)
}

@Composable
private fun ManualCard(model: ClientModel) {
    var id by remember { mutableStateOf("") }
    var key by remember { mutableStateOf("") }
    var host by remember { mutableStateOf("") }
    var port by remember { mutableStateOf("") }
    @Composable fun field(value: String, label: Int, update: (String) -> Unit) {
        OutlinedTextField(value, { update(it.take(255)) }, label = { Text(stringResource(label)) },
            enabled = !model.busy, singleLine = true, modifier = Modifier.fillMaxWidth())
    }
    field(id, R.string.pair_id) { id = it }
    field(key, R.string.pair_key) { key = it }
    field(host, R.string.pair_host) { host = it }
    field(port, R.string.pair_port) { port = it }
    Button(
        enabled = !model.busy && listOf(id, key, host, port).all { it.isNotBlank() },
        onClick = { model.previewCard { ConnectionCard.manual(id, key, host, port) } },
    ) { Text(stringResource(R.string.pair_verify)) }
}
