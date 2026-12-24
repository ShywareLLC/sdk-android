package com.sayists.shyware

import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.MessageDigest
import java.util.Base64

class TenantBallotTest {
    private val store = VoterKeyStore(MemorySecretStore(), "bigglom")
    private val beacon = TenantBallot.Beacon("AB".repeat(32), 9)
    private val enrollment = ScopeAttestation("11".repeat(32), "cd".repeat(64), "bigglom/voting/o1-p", weight = 3)

    private fun verify(pubHex: String, message: ByteArray, sigB64: String) = Ed25519Signer().run {
        init(false, Ed25519PublicKeyParameters(pubHex.hexToBytes(), 0))
        update(message, 0, message.size)
        verifySignature(Base64.getDecoder().decode(sigB64))
    }

    @Test fun castCarriesWeightScopeAndDeviceSignature() {
        val key = store.keyFor("o1-p")
        val b = TenantBallot.cast("o1-p", key, enrollment, beacon, listOf("yes"))
        val d = b.envelope.getJSONObject("data")
        assertEquals(2, b.envelope.getInt("type"))
        assertEquals(3, d.getInt("weight"))
        assertEquals("ab".repeat(32), d.getString("beacon_block_hash"))
        assertTrue(verify(key.publicKeyHex, BallotSigMessage.cast(d.getString("submission_nonce"), "o1-p", listOf("yes")), d.getString("voter_sig")))
        val expected = MessageDigest.getInstance("SHA-256").digest(("ab".repeat(32) + d.getString("submission_nonce")).hexToBytes()!!).toHex()
        assertEquals(expected, b.submissionId)
    }

    @Test fun unweightedBallotHasNoWeight() {
        val b = TenantBallot.cast("o1-p", store.keyFor("o1-p"), enrollment.copy(weight = null), beacon, listOf("no"))
        assertFalse(b.envelope.getJSONObject("data").has("weight"))
    }

    @Test fun changeSignsTheUpdateAndCarriesRecoveryHalves() {
        val key = store.keyFor("o1-p")
        val auth = JSONObject().put("payload", "x").put("identity_signature", "a").put("reconciliation_signature", "b")
        val b = TenantBallot.change("o1-p", key, enrollment, beacon, listOf("no"), "22".repeat(32), auth)
        val d = b.envelope.getJSONObject("data")
        assertEquals(6, b.envelope.getInt("type"))
        assertEquals("22".repeat(32), d.getString("old_submission_id"))
        assertTrue(verify(key.publicKeyHex, BallotSigMessage.update(d.getString("new_submission_nonce"), "o1-p", listOf("no")), d.getString("voter_sig")))
        assertEquals("b", d.getJSONObject("recovery_authorization").getString("reconciliation_signature"))
    }

    @Test fun recoveryTargetRequestIsSignedByTheNewKey() {
        val key = store.keyFor("o1-p")
        val body = TenantBallot.recoveryTargetRequest("bigglom", "o1-p", key, enrollment, now = 77)
        assertTrue(verify(key.publicKeyHex, "shyware-recovery-target:v1:bigglom/voting/o1-p:${"11".repeat(32)}:77".toByteArray(), body.getString("device_sig")))
        assertEquals(3, body.getInt("weight"))
    }

    @Test fun hybridEnrollmentAddsBothPqHalves() {
        val key = store.keyFor("o1-p")
        val plain = TenantBallot.cast("o1-p", key, enrollment, beacon, listOf("yes")).envelope.getJSONObject("data")
        assertFalse(plain.has("voter_pub_key_pq"))
        val d = TenantBallot.cast("o1-p", key, enrollment.copy(signaturePqBase64 = "cHE="), beacon, listOf("yes")).envelope.getJSONObject("data")
        assertEquals(key.pq.publicKeyHex, d.getString("voter_pub_key_pq"))
        assertEquals("cHE=", d.getString("idv_attestation_sig_pq"))
        val msg = BallotSigMessage.cast(d.getString("submission_nonce"), "o1-p", listOf("yes"))
        val ok = org.bouncycastle.crypto.signers.MLDSASigner().run {
            init(false, org.bouncycastle.crypto.params.MLDSAPublicKeyParameters(org.bouncycastle.crypto.params.MLDSAParameters.ml_dsa_65, key.pq.publicKeyHex.hexToBytes()))
            update(msg, 0, msg.size)
            verifySignature(Base64.getDecoder().decode(d.getString("voter_sig_pq")))
        }
        assertTrue("the ML-DSA-65 half signs the same device message", ok)
        assertTrue(verify(key.publicKeyHex, msg, d.getString("voter_sig")))
    }
}
