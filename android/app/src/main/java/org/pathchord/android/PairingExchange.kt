package org.pathchord.android

import java.io.ByteArrayOutputStream
import java.net.URI
import javax.net.ssl.HttpsURLConnection
import org.json.JSONObject

// Credentials exist only in memory. Do not use a data class with a generated toString.
internal class PairingExchange private constructor(
    val origin: String,
    private val credential: String,
    val state: String?,
    val expiresAtMs: Long?,
) {
    companion object {
        private val secret = Regex("[A-Za-z0-9_-]{43}")

        fun invitation(url: String, token: String): PairingExchange {
            val uri = URI(url)
            require(uri.scheme == "https" && !uri.host.isNullOrBlank() && uri.rawUserInfo == null &&
                uri.rawQuery == null && uri.fragment == null && uri.rawPath in setOf("", "/") &&
                (uri.port == -1 || uri.port in 1..65535))
            require(secret.matches(token))
            return PairingExchange(url.removeSuffix("/"), token, null, null)
        }
    }

    fun update(request: String): PairingExchange {
        require(state == null || state == "pending")
        val endpoint = if (state == null) "submit" else "receipt"
        val body = if (state == null) {
            JSONObject().put("token", credential).put("request", JSONObject(request))
        } else {
            JSONObject().put("receipt", credential)
        }.toString().toByteArray()
        require(body.size <= 16384)
        val connection = URI("$origin/api/v1/pairing/$endpoint").toURL().openConnection() as HttpsURLConnection
        try {
            connection.connectTimeout = 8_000
            connection.readTimeout = 8_000
            connection.requestMethod = "POST"
            connection.instanceFollowRedirects = false
            connection.useCaches = false
            connection.doOutput = true
            connection.setFixedLengthStreamingMode(body.size)
            connection.setRequestProperty("Content-Type", "application/json")
            connection.outputStream.use { it.write(body) }
            require(connection.responseCode in 200..299)
            val response = ByteArrayOutputStream()
            connection.inputStream.use { input ->
                val buffer = ByteArray(2048)
                val start = System.nanoTime()
                while (true) {
                    val count = input.read(buffer)
                    if (count < 0) break
                    require(System.nanoTime() - start < 10_000_000_000L)
                    require(count > 0 && count <= 16384 - response.size())
                    response.write(buffer, 0, count)
                }
            }
            return updated(JSONObject(response.toString("UTF-8")))
        } finally {
            body.fill(0)
            connection.disconnect()
        }
    }

    internal fun updated(envelope: JSONObject): PairingExchange {
        require(envelope.getBoolean("ok"))
        val data = envelope.getJSONObject("result")
        val next = data.getString("state")
        require(next in setOf("pending", "approved", "rejected", "expired", "cancelled"))
        val receipt = if (state == null) data.getString("receipt") else credential
        require(secret.matches(receipt))
        return PairingExchange(origin, if (next == "pending") receipt else "", next, data.getLong("expires_at_ms"))
    }
}
