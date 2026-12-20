package org.pathchord.android

import java.security.KeyStore
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

internal object NativeBridge {
    init {
        System.loadLibrary("pathchord_android")
    }

    external fun version(): Int
    external fun pairingDocument(input: ByteArray): String
    external fun pairingProfile(card: ByteArray, ingressId: String): ByteArray
    external fun acceptsCard(yaml: ByteArray, card: ByteArray): Boolean
    external fun validateRoutes(rules: ByteArray, geoIp: ByteArray, geoSite: ByteArray): Boolean
    external fun routeInventory(yaml: ByteArray): String
    external fun generateIdentity(): ByteArray
    external fun fingerprint(identity: ByteArray): String
    external fun editProfile(input: ByteArray, structured: Boolean): String
    external fun validateProfile(yaml: ByteArray): Boolean
    external fun requiresIdentity(yaml: ByteArray): Boolean
    external fun manage(request: String): String
    external fun networkChanged(plan: String): Boolean
    external fun networkUsage(): String

    // The descriptor is borrowed for this call only. Rust owns its duplicate.
    external fun start(root: String, fd: Int, service: Any, roots: Array<ByteArray>, yaml: ByteArray, identity: ByteArray,
        rules: ByteArray, geoIp: ByteArray, geoSite: ByteArray): Boolean
    external fun stop()
    external fun running(): Boolean
}

internal fun systemTrustRoots(): Array<ByteArray> {
    val factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
    factory.init(null as KeyStore?)
    return factory.trustManagers.filterIsInstance<X509TrustManager>()
        .flatMap { it.acceptedIssuers.toList() }
        .map { it.encoded }
        .toTypedArray()
        .also { require(it.isNotEmpty()) }
}
