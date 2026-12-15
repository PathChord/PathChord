package org.pathchord.android

import android.os.Build
import java.util.UUID
import org.json.JSONArray
import org.json.JSONObject

internal data class DeviceRule(
    val id: String = UUID.randomUUID().toString(),
    val enabled: Boolean = true,
    val apps: List<String> = emptyList(),
    val hosts: List<String> = emptyList(),
    val networks: List<String> = emptyList(),
    val ports: List<Int> = emptyList(),
    val protocol: String = "any",
    val geoIps: List<String> = emptyList(),
    val geoSites: List<String> = emptyList(),
    val action: String = "reject",
    val targets: List<String> = emptyList(),
) {
    fun encode(): JSONObject = JSONObject()
        .put("id", id).put("enabled", enabled)
        .put("apps", JSONArray(apps)).put("hosts", JSONArray(hosts))
        .put("networks", JSONArray(networks)).put("ports", JSONArray(ports))
        .put("protocol", protocol).put("geoIps", JSONArray(geoIps))
        .put("geoSites", JSONArray(geoSites)).put("action", action).put("targets", JSONArray(targets))

    companion object {
        fun decode(value: JSONObject): DeviceRule = with(value) {
            val ports = getJSONArray("ports")
            DeviceRule(getString("id"), getBoolean("enabled"), strings("apps"), strings("hosts"),
                strings("networks"), List(ports.length()) { ports.getInt(it) }, getString("protocol"),
                strings("geoIps"), strings("geoSites"), getString("action"), strings("targets"))
        }
    }
}

internal fun JSONObject.strings(key: String): List<String> {
    val values = getJSONArray(key)
    return List(values.length()) { values.getString(it) }
}

internal data class RouteSettings(
    val rules: List<DeviceRule> = emptyList(),
    val revision: String = "",
    val ip: String = "",
    val site: String = "",
) {
    fun encode(): ByteArray = JSONObject().put("version", 1).put("revision", revision)
        .put("ip", ip).put("site", site).put("rules", JSONArray(rules.map { it.encode() }))
        .toString().toByteArray()

    fun nativeRules(): ByteArray {
        require(Build.VERSION.SDK_INT >= 29 || rules.none { it.enabled && it.apps.isNotEmpty() })
        return JSONArray(rules.map { it.encode() }).toString().toByteArray()
    }

    companion object {
        fun decode(bytes: ByteArray): RouteSettings {
            val data = JSONObject(String(bytes, Charsets.UTF_8))
            require(data.getInt("version") == 1)
            val rows = data.getJSONArray("rules")
            return RouteSettings(List(rows.length()) { DeviceRule.decode(rows.getJSONObject(it)) },
                data.getString("revision"), data.getString("ip"), data.getString("site"))
        }
    }
}

internal data class RoutePayload(
    val revision: String, val rules: ByteArray, val ip: ByteArray, val site: ByteArray,
) : AutoCloseable {
    fun validate() = NativeBridge.validateRoutes(rules, ip, site)

    override fun close() {
        rules.fill(0)
        ip.fill(0)
        site.fill(0)
    }
}
