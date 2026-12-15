package org.pathchord.android

import android.graphics.Bitmap
import android.graphics.Color
import android.graphics.ImageDecoder
import android.content.ContentResolver
import android.net.Uri
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.EncodeHintType
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel
import com.google.zxing.BarcodeFormat
import org.json.JSONArray
import org.json.JSONObject

internal class PinConflict : Exception()

internal data class ConnectionCard(
    val json: String,
    val id: String,
    val fingerprint: String,
    val endpoints: List<String>,
    val invitation: PairingExchange? = null,
) {
    companion object {
        fun parse(bytes: ByteArray): ConnectionCard {
            require(bytes.size in 1..16384)
            val normalized = NativeBridge.pairingDocument(bytes)
            val obj = JSONObject(normalized)
            if (obj.getString("kind") == "invitation") {
                val connection = obj.getJSONObject("connection")
                require(connection.getString("kind") == "connection")
                val exchange = PairingExchange.invitation(obj.getString("exchangeUrl"), obj.getString("token"))
                return parse(connection.toString().toByteArray()).copy(invitation = exchange)
            }
            require(obj.getString("kind") == "connection")
            val endpoints = obj.getJSONArray("endpoints")
            return ConnectionCard(
                normalized, obj.getString("egressId"), obj.getString("publicKey"),
                (0 until endpoints.length()).map { i ->
                    val endpoint = endpoints.getJSONObject(i)
                    val host = endpoint.getString("host")
                    val address = if (':' in host) "[$host]" else host
                    "$address:${endpoint.getInt("port")}"
                },
            )
        }

        fun manual(id: String, key: String, host: String, port: String): ConnectionCard {
            val endpoint = JSONObject().put("host", host.trim()).put("port", port.toInt())
            val doc = JSONObject().put("kind", "connection").put("v", 1)
                .put("egressId", id.trim()).put("publicKey", key.trim())
                .put("endpoints", JSONArray().put(endpoint))
            return parse(doc.toString().toByteArray())
        }
    }
}

internal fun requestQr(request: String): Bitmap {
    val matrix = QRCodeWriter().encode(request, BarcodeFormat.QR_CODE, 768, 768,
        mapOf(EncodeHintType.ERROR_CORRECTION to ErrorCorrectionLevel.M, EncodeHintType.MARGIN to 4))
    val pixels = IntArray(matrix.width * matrix.height) {
        if (matrix[it % matrix.width, it / matrix.width]) Color.BLACK else Color.WHITE
    }
    return Bitmap.createBitmap(pixels, matrix.width, matrix.height, Bitmap.Config.ARGB_8888)
}

internal fun readQr(bitmap: Bitmap): ByteArray {
    val w = bitmap.width
    val h = bitmap.height
    require(w in 1..2048 && h in 1..2048)
    val pixels = IntArray(w * h)
    bitmap.getPixels(pixels, 0, w, 0, 0, w, h)
    val image = RGBLuminanceSource(w, h, pixels)
    return QRCodeReader().decode(
        BinaryBitmap(HybridBinarizer(image)),
        mapOf(DecodeHintType.TRY_HARDER to true, DecodeHintType.CHARACTER_SET to "UTF-8"),
    ).text.toByteArray()
}

internal fun readQrFile(resolver: ContentResolver, uri: Uri): ByteArray {
    val bitmap = ImageDecoder.decodeBitmap(ImageDecoder.createSource(resolver, uri)) { decoder, info, _ ->
        decoder.allocator = ImageDecoder.ALLOCATOR_SOFTWARE
        val longest = maxOf(info.size.width, info.size.height)
        require(longest in 1..32768)
        decoder.setTargetSampleSize((longest + 2047) / 2048)
    }
    return try { readQr(bitmap) } finally { bitmap.recycle() }
}
