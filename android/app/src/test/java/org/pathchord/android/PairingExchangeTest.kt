package org.pathchord.android

import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class PairingExchangeTest {
    private val token = "a".repeat(43)
    private val receipt = "b".repeat(43)

    @Test fun rejectsNonOriginUrls() {
        for (url in listOf("http://pair.test", "https://u@pair.test", "https://pair.test/path",
            "https://pair.test#bad", "https://pair.test?token=bad", "https://pair.test:0")) {
            assertThrows(IllegalArgumentException::class.java) { PairingExchange.invitation(url, token) }
        }
    }

    @Test fun keepsReceiptPrivateAndRequiresExplicitApproval() {
        val invitation = PairingExchange.invitation("https://pair.test/", token)
        assertEquals("https://pair.test", invitation.origin)
        assertFalse(invitation.toString().contains(token))
        val pending = invitation.updated(JSONObject(
            """{"ok":true,"result":{"state":"pending","expires_at_ms":1234,"receipt":"$receipt"}}"""
        ))
        assertEquals("pending", pending.state)
        assertFalse(pending.toString().contains(receipt))
        assertEquals("approved", pending.updated(JSONObject(
            """{"ok":true,"result":{"state":"approved","expires_at_ms":1234}}"""
        )).state)
    }
}
