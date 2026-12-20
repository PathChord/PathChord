package org.pathchord.android

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject

// Never put decrypted documents in a saved-state bundle or a log message.
internal class EditorSource(val info: ProfileInfo, val yaml: String)

private suspend fun convert(text: String, structured: Boolean): JSONObject = withContext(Dispatchers.Default) {
    val bytes = text.toByteArray()
    try { JSONObject(NativeBridge.editProfile(bytes, structured)) } finally { bytes.fill(0) }
}

private fun resources(rows: JSONArray) = (0 until rows.length()).associate { i ->
    val row = rows.getJSONObject(i)
    val meta = row.getJSONObject("metadata")
    val ns = meta.optString("namespace", "default")
    "${row.getString("kind")}/$ns/${meta.getString("name")}" to row
}

@Composable
private fun ProfileField(path: String, value: Any, update: (Any) -> Unit) {
    when (value) {
        is JSONObject -> value.keys().asSequence().toList().forEach { key ->
            ProfileField("$path.$key", value.get(key)) { value.put(key, it) }
        }
        is JSONArray -> repeat(value.length()) { i ->
            ProfileField("$path[$i]", value.get(i)) { value.put(i, it) }
        }
        is Boolean -> {
            var checked by remember { mutableStateOf(value) }
            Row {
                Checkbox(checked, { checked = it; update(it) })
                Text(path)
            }
        }
        else -> if (value !== JSONObject.NULL) {
            var text by remember { mutableStateOf(value.toString()) }
            val private = path.contains("url", true) || path.contains("header", true)
            OutlinedTextField(text, {
                text = it
                update(when (value) {
                    is Int, is Long -> it.toLongOrNull() ?: it
                    is Double -> it.toDoubleOrNull()?.takeIf { n -> n.isFinite() } ?: it
                    else -> it
                })
            }, label = { Text(path) }, modifier = Modifier.fillMaxWidth(),
                visualTransformation = if (private) PasswordVisualTransformation() else VisualTransformation.None)
        }
    }
}

@Composable
internal fun ProfileEditor(model: ClientModel, source: EditorSource) {
    val scope = rememberCoroutineScope()
    var yaml by remember { mutableStateOf(source.yaml) }
    var rows by remember { mutableStateOf<JSONArray?>(null) }
    var original by remember { mutableStateOf<Map<String, JSONObject>>(emptyMap()) }
    var review by remember { mutableStateOf<Map<String, JSONObject>?>(null) }
    var name by remember { mutableStateOf(source.info.name.take(118) + " (2)") }
    var verified by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<Int?>(null) }
    var discard by remember { mutableStateOf(false) }
    val locked = busy || model.busy
    fun switch(form: Boolean, preview: Boolean = false) {
        if (busy) return
        busy = true
        error = null
        val input = rows?.toString() ?: yaml
        val structured = rows != null
        scope.launch {
            try {
                val result = convert(input, structured)
                if (!result.has("rows") || (preview && !result.optBoolean("valid"))) {
                    error = result.optInt("line", 0)
                    return@launch
                }
                val next = result.getJSONArray("rows")
                if (original.isEmpty()) {
                    val start = convert(source.yaml, false).optJSONArray("rows")
                    if (start != null) original = resources(start)
                }
                yaml = result.getString("yaml")
                rows = if (form) next else null
                if (preview) {
                    verified = false
                    review = resources(next)
                }
            } finally { busy = false }
        }
    }
    LaunchedEffect(source) { switch(true) }
    Dialog(onDismissRequest = { if (!locked) discard = true },
        properties = DialogProperties(usePlatformDefaultWidth = false, securePolicy = SecureFlagPolicy.SecureOn)) {
        Surface(Modifier.fillMaxSize()) {
            Column(Modifier.safeDrawingPadding().imePadding().padding(12.dp)) {
                Text(stringResource(R.string.editor_open), style = MaterialTheme.typography.titleLarge)
                Text(stringResource(R.string.editor_hint), style = MaterialTheme.typography.bodySmall)
                val changes = review
                val fields = rows
                if (busy) LinearProgressIndicator(Modifier.fillMaxWidth())
                when {
                    busy -> Spacer(Modifier.weight(1f))
                    changes != null -> {
                        val diff = (original.keys + changes.keys).filter { original[it].toString() != changes[it].toString() }
                        LazyColumn(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            item {
                                OutlinedTextField(name, { name = it }, label = { Text(stringResource(R.string.editor_name)) })
                                Text(stringResource(if (diff.isEmpty()) R.string.editor_none else R.string.editor_changes))
                            }
                            diff.forEach { key -> item { Text(key) } }
                            changes.values.filter { it.optString("kind") == "Egress" }.forEach { row ->
                                item {
                                    val spec = row.getJSONObject("spec")
                                    Text(row.getJSONObject("metadata").getString("name"))
                                    Text(spec.optString("endpoints"))
                                    Text(spec.optString("publicKey"))
                                    Text(spec.optString("nextPublicKey"))
                                }
                            }
                            item { Row {
                                Checkbox(verified, { verified = it })
                                Text(stringResource(R.string.editor_verify))
                            } }
                        }
                    }
                    fields != null -> {
                        TextButton({ switch(false) }, Modifier.testTag("editor-yaml")) { Text("YAML") }
                        key(fields) {
                            LazyColumn(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                items(fields.length()) { i ->
                                    val row = fields.getJSONObject(i)
                                    Text(row.getString("kind"), style = MaterialTheme.typography.titleMedium)
                                    ProfileField("metadata", row.getJSONObject("metadata")) {}
                                    ProfileField("spec", row.getJSONObject("spec")) {}
                                }
                                item { TextButton({
                                    fields.put(JSONObject("""{"apiVersion":"pathchord.io/v1","kind":"Subscription","metadata":{"name":"provider-${fields.length()}"},"spec":{"source":{"type":"auto","url":""},"refresh":{"intervalSeconds":3600,"timeoutSeconds":30,"maxAttempts":3,"backoffSeconds":5}}}"""))
                                    switch(true)
                                }) { Text(stringResource(R.string.editor_add)) } }
                            }
                        }
                    }
                    else -> {
                        Row {
                            TextButton({ switch(true) }) { Text(stringResource(R.string.editor_form)) }
                            TextButton({ switch(false) }) { Text(stringResource(R.string.editor_format)) }
                        }
                        OutlinedTextField(yaml, { yaml = it; error = null }, Modifier.fillMaxWidth().weight(1f),
                            label = { Text("YAML") }, textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace))
                    }
                }
                error?.let { Text(stringResource(R.string.editor_bad) + if (it > 0) " · YAML $it" else "", color = MaterialTheme.colorScheme.error) }
                if (model.message == R.string.import_failed) Text(stringResource(R.string.import_failed))
                Row {
                    TextButton({ if (review == null) discard = true else review = null }, enabled = !locked) {
                        Text(stringResource(if (review == null) android.R.string.cancel else R.string.editor_back))
                    }
                    if (review == null) Button({ switch(false, true) }, enabled = !locked) { Text(stringResource(R.string.editor_review)) }
                    else Button({ model.saveCopy(source, name, yaml) }, enabled = !locked && verified && name.isNotBlank()) {
                        Text(stringResource(R.string.editor_save))
                    }
                }
            }
        }
    }
    if (discard) AlertDialog(onDismissRequest = { discard = false },
        title = { Text(stringResource(R.string.editor_discard)) },
        confirmButton = { TextButton(model::closeEditor) { Text(stringResource(android.R.string.ok)) } },
        dismissButton = { TextButton({ discard = false }) { Text(stringResource(android.R.string.cancel)) } })
}
