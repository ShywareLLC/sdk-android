package com.sayists.shyware

import org.bouncycastle.crypto.params.MLDSAParameters
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters
import org.bouncycastle.crypto.signers.MLDSASigner
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Base64

class MessengerTest {
    private val key = ByteArray(32) { 7 }
    private val scope = "shychat/chat/c-" + "a".repeat(32)

    // Sealed by the web SDK (WebCrypto AES-GCM, iv 09*12, key 07*32).
    private val webPayload = JSONObject("""{"v":"shychat-message-v1","iv":"CQkJCQkJCQkJCQkJ","ct":"XKfw8caE41uCCq5UioWDPUgjQd8WiIWvAox8hLQYaBm2x8vhgyYIKl2BlSRyGdLmUWarwCKklH5VVTGneCZKvjZd9T+hD7XzCOLbSq6H8a0iBO4="}""")

    @Test fun opensWebSealedMessage() {
        val m = MessengerCrypto.open(key, scope, webPayload)!!
        assertEquals("hello ✓", m.getString("text"))
        assertEquals("alice", m.getString("from"))
        assertEquals("2026-12-25T00:00:00.000Z", m.getString("at"))
    }

    @Test fun refusesOtherScopeOrKey() {
        assertNull(MessengerCrypto.open(key, "shychat/chat/c-" + "b".repeat(32), webPayload))
        assertNull(MessengerCrypto.open(ByteArray(32) { 8 }, scope, webPayload))
        assertNull(MessengerCrypto.open(key, scope, JSONObject().put("v", "other")))
    }

    @Test fun sealRoundTripsWithFreshIv() {
        val msg = JSONObject().put("text", "hi").put("from", "bob").put("at", "t")
        val a = MessengerCrypto.seal(key, scope, msg)
        val b = MessengerCrypto.seal(key, scope, msg)
        assertEquals(setOf("v", "iv", "ct"), a.keys().asSequence().toSet())
        assertNotEquals(a.getString("iv"), b.getString("iv"))
        assertEquals("hi", MessengerCrypto.open(key, scope, a)!!.getString("text"))
        assertFalse(a.toString().contains("hi\""))
    }

    @Test fun deviceMessageMatchesWeb() {
        assertEquals(
            "submit:" + "ab".repeat(32) + ":$scope:ead8b0e4e25c233a81aaac4223ee52cabcd6a21873abc5aaf5fe9886bdb132cf",
            MessengerCrypto.deviceMessage("submit", "ab".repeat(32), scope, """{"v":"x"}"""))
        assertEquals("withdraw:00:$scope:", MessengerCrypto.deviceMessage("withdraw", "00", scope, null))
    }

    @Test fun envelopeIsSignedOverTheDeviceMessage() {
        val device = VoterKey.random()
        val enrollment = ScopeAttestation("cd".repeat(32), "sig", null)
        val beacon = TenantBallot.Beacon("EF".repeat(32), 42)
        val payload = MessengerCrypto.seal(key, scope, JSONObject().put("text", "x")).toString()
        val env = MessengerCrypto.envelope("submit", "shychat", "c-" + "a".repeat(32), device, enrollment, beacon, payloadJson = payload)
        assertEquals("submit", env.envelope.getString("op"))
        val d = env.envelope.getJSONObject("data")
        assertEquals("ef".repeat(32), d.getString("beacon_block_hash"))
        assertEquals(payload, d.getString("payload_json"))
        assertEquals(TenantBallot.submissionId("ef".repeat(32), d.getString("submission_nonce")), env.submissionId)
        val msg = MessengerCrypto.deviceMessage("submit", d.getString("submission_nonce"), scope, payload).toByteArray()
        val verifier = MLDSASigner().apply {
            init(false, MLDSAPublicKeyParameters(MLDSAParameters.ml_dsa_65, d.getString("device_pub_key").hexToBytes()))
            update(msg, 0, msg.size)
        }
        assertTrue(verifier.verifySignature(Base64.getDecoder().decode(d.getString("device_sig"))))

        val kept = VoterKey.fromSeedHex(device.seedHex())
        assertEquals(device.publicKeyHex, kept.publicKeyHex)
        val w = MessengerCrypto.envelope("withdraw", "shychat", "c-" + "a".repeat(32), kept, enrollment, beacon, oldSubmissionId = env.submissionId)
        assertEquals(env.submissionId, w.envelope.getJSONObject("data").getString("old_submission_id"))
        assertFalse(w.envelope.getJSONObject("data").has("payload_json"))
    }
}
