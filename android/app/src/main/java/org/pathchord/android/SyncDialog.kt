package org.pathchord.android

import android.graphics.Bitmap
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalResources
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy
import kotlinx.coroutines.*
import org.json.JSONObject
import java.time.Instant
import java.util.UUID

private fun JSONObject.entries(name: String): List<JSONObject> {
    val rows = optJSONArray(name) ?: return emptyList()
    return List(rows.length()) { rows.getJSONObject(it) }
}

private fun JSONObject.identity() = listOf(
    optString("namespace", "default"), optString("kind"), optString("name"),
).joinToString("/")

private class Decision(val action: String, val body: JSONObject, val generation: Long, val summary: String, val recovery: JSONObject? = null)
private class Stale : Exception()

internal fun syncInvitation(bytes: ByteArray): JSONObject {
    require(bytes.size in 1..16384)
    val doc = JSONObject(bytes.decodeToString(throwOnInvalidSequence = true))
    require(doc.getString("kind") == "pathchord-sync-invitation" && doc.getInt("version") == 1)
    require(doc.getString("origin").startsWith("https://") && doc.getString("secret").isNotEmpty())
    UUID.fromString(doc.getString("namespaceId"))
    UUID.fromString(doc.getString("epoch"))
    return doc
}

// Never save a token, invitation, QR bitmap or review handle across activities.
@Composable
internal fun SyncDialog(close: () -> Unit) {
    val context = LocalContext.current
    val resources = LocalResources.current
    val owner = remember { IngressVpnService.owner }
    val scope = rememberCoroutineScope()
    var generation by remember { mutableStateOf<Long?>(null) }
    var sources by remember { mutableStateOf(emptyList<JSONObject>()) }
    var items by remember { mutableStateOf(emptyList<JSONObject>()) }
    var selected by remember { mutableStateOf("") }
    var decision by remember { mutableStateOf<Decision?>(null) }
    var busy by remember { mutableStateOf(false) }
    var message by remember { mutableIntStateOf(0) }
    var qr by remember { mutableStateOf<Bitmap?>(null) }
    var manual by remember { mutableStateOf(false) }
    var origin by remember { mutableStateOf("") }
    var namespace by remember { mutableStateOf("") }
    var token by remember { mutableStateOf("") }
    fun launch(block: suspend () -> Unit) {
        if (busy) return
        busy = true
        message = 0
        scope.launch {
            try { block() }
            catch (e: CancellationException) { throw e }
            catch (e: Exception) {
                message = if (e is Stale) R.string.sync_stale else R.string.sync_failure
                decision = null
                generation = null
                items = emptyList()
                sources = emptyList()
            } finally { busy = false }
        }
    }
    suspend fun call(action: String, body: JSONObject, preview: Boolean = false, expected: Long? = null): JSONObject {
        check(owner != null && IngressVpnService.owner === owner)
        val command = JSONObject().put("operation", "sync.$action").put("body", body).put("preview", preview)
        if (expected != null) command.put("generation", expected)
        val request = JSONObject().put("requestId", UUID.randomUUID().toString()).put("sync", command)
        val reply = withContext(Dispatchers.IO) { JSONObject(NativeBridge.manage(request.toString())) }
        check(IngressVpnService.owner === owner)
        if (reply.optJSONObject("error")?.optString("code") == "GENERATION_CONFLICT") throw Stale()
        check(reply.getBoolean("ok"))
        val observed = reply.getJSONObject("observed_generation")
        check(observed.getString("scope") == "sync")
        val value = observed.getLong("value")
        if (action == "status") generation = value else if (expected == null && generation != value) throw Stale()
        return reply.getJSONObject("result")
    }
    suspend fun refresh() {
        items = emptyList()
        sources = call("status", JSONObject()).entries("sources")
    }
    fun prepare(action: String, body: JSONObject, description: String) = launch {
        val expected = checkNotNull(generation)
        val summary = StringBuilder(description)
        var recovery: JSONObject? = null
        if (action in setOf("recover", "review", "restore", "merge", "link", "localize", "detach")) {
            val detail = call(action, body, preview = true)
            check(detail.getString("source") == body.getString("source"))
            body.put("preview_id", detail.getString("preview_id"))
            if (action == "recover") {
                recovery = detail
                summary.append("\n").append(detail.getString("decision"))
                for (key in listOf("previous", "proposed")) {
                    detail.optJSONObject(key)?.let {
                        summary.append("\n").append(it.getString("epoch")).append(" #").append(it.getLong("revision"))
                    }
                }
                summary.append("\n").append(resources.getString(R.string.sync_recovery_counts,
                    detail.optInt("held"), detail.optInt("denial_count"), detail.optInt("unresolved_mappings")))
                summary.append("\n").append(detail.getString("plan_digest"))
                if (detail.optString("decision") == "enroll_new_uuid") summary.append("\n").append(resources.getString(R.string.sync_new_uuid))
            }
            if (body.optBoolean("identity")) {
                val peer=detail.getJSONObject("identity")
                summary.append("\n").append(peer.getString("peer")).append(" → ").append(peer.getString("target"))
                    .append("\n").append(peer.getString("fingerprint"))
                    .append("\n").append(resources.getString(R.string.sync_verify))
            }
            for (change in detail.entries("changes")) {
                summary.append("\n").append(change.identity()).append(" · ").append(change.getString("operation"))
                summary.append("\n").append(change.getString("digest"))
            }
            for (edit in detail.entries("discarded_edits")) {
                summary.append("\n").append(resources.getString(R.string.sync_discard)).append(" · ")
                    .append(edit.getJSONObject("resource").identity())
            }
            if (action == "detach") for (entry in detail.entries("affected")) {
                summary.append("\n").append(entry.getJSONObject("resource").identity())
            }
        }
        decision = Decision(action, body, expected, summary.toString(), recovery)
    }
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.GetContent()) { uri ->
        if (uri != null) launch {
            val invitation = withContext(Dispatchers.IO) {
                val bytes = readQrFile(context.contentResolver, uri)
                try { syncInvitation(bytes) } finally { bytes.fill(0) }
            }
            decision = Decision("join", JSONObject().put("invitation", invitation), checkNotNull(generation),
                listOf(invitation.getString("origin"), invitation.getString("namespaceId"), invitation.getString("epoch"),
                    invitation.getJSONObject("grant").getString("permission"), invitation.getString("expiresAt"),
                    resources.getString(R.string.sync_trust)).joinToString("\n"))
        }
    }
    LaunchedEffect(owner) { launch { refresh() } }
    val pending = decision
    val image = qr
    Dialog(onDismissRequest = close, properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn)) {
        Surface(shape = MaterialTheme.shapes.large) {
            Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(20.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(stringResource(R.string.sync_title), style = MaterialTheme.typography.titleLarge)
                if (busy) LinearProgressIndicator(Modifier.fillMaxWidth())
                if (message != 0) Text(stringResource(message))
                if (image != null) {
                    Image(image.asImageBitmap(), stringResource(R.string.sync_invite), Modifier.fillMaxWidth().aspectRatio(1f))
                    Text(stringResource(R.string.sync_private))
                    TextButton(onClick = { qr = null }) { Text(stringResource(android.R.string.ok)) }
                } else if (pending != null) {
                    Text(pending.summary)
                    Row {
                        TextButton(onClick = { decision = null }) { Text(stringResource(android.R.string.cancel)) }
                        if (pending.recovery != null && pending.body.optString("action") in listOf("inspect","resume")) {
                            val page = pending.body.optInt("page")
                            fun choose(action: String, title: Int, index: Int = 0) {
                                val input = JSONObject().put("source",pending.body.getString("source")).put("action",action).put("page",index)
                                prepare("recover",input,resources.getString(title)+"\n"+pending.recovery.optString("origin"))
                            }
                            Column {
                                if (page > 0) TextButton(enabled=!busy,onClick={ choose("inspect",R.string.sync_previous,page-1) }) { Text(stringResource(R.string.sync_previous)) }
                                if ((page+1)*32 < pending.recovery.optInt("total")) TextButton(enabled=!busy,onClick={ choose("inspect",R.string.sync_next,page+1) }) { Text(stringResource(R.string.sync_next)) }
                                TextButton(enabled=!busy,onClick={ choose("defer",R.string.sync_defer) }) { Text(stringResource(R.string.sync_defer)) }
                                if (pending.recovery.optString("decision") in listOf("review_epoch","review_current"))
                                    Button(enabled=!busy,onClick={ choose("confirm",R.string.sync_accept_epoch) }) { Text(stringResource(R.string.sync_accept_epoch)) }
                            }
                        } else Button(enabled = !busy, onClick = { launch {
                            decision = null
                            if (generation != pending.generation) throw Stale()
                            val reply = call(pending.action, pending.body, expected = pending.generation)
                            if (pending.action == "invite") {
                                val encoded = reply.getJSONObject("invitation").toString()
                                qr = withContext(Dispatchers.Default) { requestQr(encoded) }
                            }
                            refresh()
                            message = if (reply.optString("activation") == "pending_reload") R.string.sync_staged else R.string.sync_done
                        } }) { Text(stringResource(android.R.string.ok)) }
                    }
                } else if (manual) {
                    OutlinedTextField(origin, { origin = it }, label = { Text("HTTPS") }, singleLine = true)
                    OutlinedTextField(namespace, { namespace = it }, label = { Text("Namespace UUID") }, singleLine = true)
                    OutlinedTextField(token, { token = it }, singleLine = true, visualTransformation = PasswordVisualTransformation(),
                        label = { Text(stringResource(R.string.sync_token)) })
                    Button(enabled = !busy && token.isNotBlank() && namespace.isNotBlank() && origin.startsWith("https://"), onClick = {
                        val settings = JSONObject().put("origin", origin.trim()).put("namespaceId", namespace.trim()).put("direction","manual")
                        prepare("configure", JSONObject().put("settings", settings).put("token", token.trim()), origin + "\n" + namespace)
                        token = ""
                        manual = false
                    }) { Text(stringResource(R.string.sync_add)) }
                    TextButton(onClick = { token = ""; manual = false }) { Text(stringResource(android.R.string.cancel)) }
                } else {
                    TextButton(enabled = !busy, onClick = { launch { refresh() } }) { Text(stringResource(R.string.sync_refresh)) }
                    if (generation != null) {
                        Button(enabled = !busy, onClick = { manual = true }) { Text(stringResource(R.string.sync_add)) }
                        OutlinedButton(enabled = !busy, onClick = { picker.launch("image/*") }) { Text(stringResource(R.string.sync_scan)) }
                    }
                    for (item in sources) {
                        val source = item.getString("source")
                        val host = item.getString("origin")
                        fun input() = JSONObject().put("source", source)
                        HorizontalDivider()
                        Text(host, style = MaterialTheme.typography.titleMedium)
                        Text(source)
                        Text(listOf(item.optString("mode"),item.optString("direction"),"#"+item.optLong("head")).joinToString(" · "))
                        TextButton(enabled=!busy,onClick={
                            prepare("recover",input().put("action",if(item.optString("recovery")=="deferred") "resume" else "inspect"),host+"\n"+source)
                        }) { Text(stringResource(R.string.sync_recover)) }
                        if (item.optBoolean("uploads_paused")) Text(stringResource(R.string.sync_paused))
                        FlowRow {
                            for ((op, title) in listOf("diff" to R.string.sync_diff,"history" to R.string.sync_history)) {
                                TextButton(enabled = !busy, onClick = { launch {
                                    items = call(op,input()).entries("items")
                                    selected = source
                                } }) { Text(stringResource(title)) }
                            }
                            for ((op, title) in listOf("fetch" to R.string.sync_fetch, "pull" to R.string.sync_pull, "detach" to R.string.sync_detach)) {
                                if (op == "pull" && item.optString("direction") == "push") continue
                                TextButton(enabled = !busy, onClick = { prepare(op,input(),resources.getString(title)+"\n"+host+"\n"+source) }) { Text(stringResource(title)) }
                            }
                            if (!item.optBoolean("uploads_paused")) TextButton(enabled = !busy, onClick = {
                                val grant = JSONObject().put("name","Reader").put("permission","read").put("expiresAt",JSONObject.NULL)
                                prepare("invite",input().put("grant",grant).put("expires_at",Instant.now().plusSeconds(600).toString()),
                                    resources.getString(R.string.sync_invite)+"\n"+host+"\n"+resources.getString(R.string.sync_private))
                            }) { Text(stringResource(R.string.sync_invite)) }
                        }
                        for (delivery in item.entries("deliveries")) {
                            val cid=delivery.getString("commit_id")
                            val status=delivery.getString("status")
                            Text("$cid · $status")
                            if (status=="ready" && !item.optBoolean("uploads_paused") && item.optString("direction")!="pull")
                                TextButton(enabled=!busy,onClick={prepare("push",input().put("commit_id",cid),host+"\n"+cid)}){Text(stringResource(R.string.sync_push))}
                            if (status in setOf("ready","waiting","held"))
                                TextButton(enabled=!busy,onClick={prepare("cancel",input().put("commit_id",cid),resources.getString(R.string.sync_cancel)+"\n"+cid)}){Text(stringResource(R.string.sync_cancel))}
                        }
                        if (selected != source) continue
                        if (items.isEmpty()) Text(stringResource(R.string.sync_empty))
                        for (record in items) {
                            val change=record.getJSONObject("change")
                            val cid=record.getString("commit_id")
                            val gid=change.optString("group_id")
                            Text(change.identity()+" · "+change.optString("operation"))
                            Text(change.getString("digest"),style=MaterialTheme.typography.bodySmall)
                            if (record.optBoolean("truncated") || gid.isBlank()) { Text(stringResource(R.string.sync_incomplete)); continue }
                            val deleting=items.any { it.optString("commit_id")==cid && it.getJSONObject("change").optString("group_id")==gid &&
                                it.getJSONObject("change").optString("operation")=="delete" }
                            val applied=record.optLong("applied")
                            val unlinked=record.optBoolean("unlinked")
                            FlowRow {
                                val operations = buildList {
                                    if (change.optString("kind")=="DeviceGrant") {
                                        if (!unlinked && !deleting) add("review" to R.string.sync_review)
                                        return@buildList
                                    }
                                    if (unlinked && !deleting) add("link" to R.string.sync_link)
                                    if (!unlinked && record.getLong("revision")>applied) add("review" to R.string.sync_review)
                                    if (!unlinked && applied>0 && !deleting) {
                                        add("merge" to R.string.sync_merge)
                                        add("restore" to R.string.sync_restore)
                                        add("localize" to R.string.sync_localize)
                                        add("commit" to R.string.sync_commit)
                                    }
                                }
                                for ((op,title) in operations) TextButton(enabled=!busy,onClick={
                                    val key=JSONObject().put("kind",change.getString("kind")).put("name",change.getString("name"))
                                        .put("namespace",change.optString("namespace","default"))
                                    val body=when(op){
                                        "localize" -> input().put("resource",key)
                                        "commit" -> input().put("resources",org.json.JSONArray().put(key))
                                        else -> input().put("commit_id",cid).put("group_id",gid)
                                    }
                                    if (change.optString("kind")=="DeviceGrant") body.put("identity",true)
                                    if (op=="review" && deleting) body.put("confirm_delete",true)
                                    prepare(op,body,resources.getString(title)+"\n"+host+"\n"+change.identity())
                                }) { Text(stringResource(title)) }
                            }
                        }
                    }
                }
                TextButton(onClick=close){Text(stringResource(android.R.string.cancel))}
            }
        }
    }
}
