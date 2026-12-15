package org.pathchord.android

import org.json.JSONObject
import java.util.UUID

// Only project fields used on screen. Raw control replies and failure details
// never enter the state saved across activity recreation.
internal data class Node(
    val id: String, val protocol: String?, val state: String, val eligible: Boolean,
    val selected: Boolean, val rttMs: Long?, val diagnostic: String?,
)

internal data class Provider(val id: String, val state: String, val enabled: Boolean, val count: Long)
internal data class Connection(
    val id: String, val protocol: String, val target: String, val state: String,
    val sent: Long, val received: Long,
)

internal data class Snapshot(
    val generation: Long, val sent: Long, val received: Long, val readyPaths: Long,
    val sessions: Long, val streams: Long, val nodes: List<Node>,
    val subscriptions: List<Provider>, val connections: List<Connection>,
    val routeHits: Map<String, Long> = emptyMap(), val routeMisses: Long = 0,
) {
    companion object {
        fun decode(reply: String): Snapshot {
            val json = JSONObject(reply)
            require(json.getBoolean("ok"))
            return with(json) {
                Snapshot(
                    getLong("generation"), getLong("sentBytes"), getLong("receivedBytes"),
                    getLong("readyPaths"), getLong("sessions"), getLong("streams"),
                    rows("nodes") {
                        Node(
                            getString("id"), if (isNull("protocol")) null else getString("protocol"), getString("state"),
                            getBoolean("eligible"), getBoolean("selected"),
                            if (isNull("rttMs")) null else getLong("rttMs"),
                            if (isNull("diagnostic")) null else getString("diagnostic"),
                        )
                    },
                    rows("subscriptions") {
                        Provider(getString("id"), getString("state"), getBoolean("enabled"), getLong("count"))
                    },
                    rows("connections") {
                        Connection(
                            getString("id"), getString("protocol"), getString("target"),
                            getString("state"), getLong("sentBytes"), getLong("receivedBytes"),
                        )
                    },
                    optJSONObject("routeHits")?.let { hits ->
                        hits.keys().asSequence().associateWith { hits.getLong(it) }
                    }.orEmpty(),
                    optLong("routeMisses"),
                )
            }
        }

        private fun <T> JSONObject.rows(name: String, row: JSONObject.() -> T): List<T> {
            val array = getJSONArray(name)
            return List(array.length()) { index -> row(array.getJSONObject(index)) }
        }
    }
}

internal enum class Action(val op: String) { REFRESH("refresh"), SELECT("select"), PROBE("probe") }

// An action belongs to the generation shown when the user tapped it. Never
// rewrite the generation or silently retry a rejected command.
internal fun request(action: Action, generation: Long, id: String? = null): String {
    require((action == Action.PROBE) == (id == null))
    return JSONObject()
        .put("op", action.op)
        .put("generation", generation)
        .put("requestId", UUID.randomUUID().toString())
        .put("id", id)
        .toString()
}
