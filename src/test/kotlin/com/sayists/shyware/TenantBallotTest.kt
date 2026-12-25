package com.sayists.shyware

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
    private val enrollment = ScopeAttestation("11".repeat(32), "cd".repeat(3309), "bigglom/voting/o1-p", weight = 3)

    private fun verify(pubHex: String, message: ByteArray, sigB64: String) = mldsaVerifies(pubHex, message, sigB64)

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

    @Test fun changeSignsTheUpdateAndCarriesTheRecoveryAuthorization() {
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

    @Test fun aSeedGivesTheSameKeyAsNodeWebAndCore() {
        // sha256 of the raw public key for seed 07*32: Node 24 (OpenSSL 3.5), @noble/post-quantum and circl agree.
        val key = VoterKey("07".repeat(32).hexToBytes()!!)
        assertEquals("d3a1e51ecf491b79ca7691bd269271f8d8e8d94313a6abcc6c8ae8bc34b5f9aa",
            MessageDigest.getInstance("SHA-256").digest(key.publicKeyHex.hexToBytes()!!).toHex())
    }

    @Test fun ballotsCarryOneMlDsaKeyAndSignature() {
        val key = store.keyFor("o1-p")
        val d = TenantBallot.cast("o1-p", key, enrollment, beacon, listOf("yes")).envelope.getJSONObject("data")
        assertEquals(3904, d.getString("voter_pub_key").length)
        assertEquals(3309, Base64.getDecoder().decode(d.getString("voter_sig")).size)
        assertFalse(d.keys().asSequence().any { it.endsWith("_pq") })
    }

    @Test fun sealedCommitmentMatchesCoreAndWeb() {
        assertEquals("3a2d24f43ed843d8558c962db33262b49866257a0b58b95381be287a66f9320c",
            BallotSigMessage.sealedCommitment("poll", listOf("yes"), "5".repeat(64)))
    }

    @Test fun sealedCastCarriesOnlyTheCommitmentAndRevealOpensIt() {
        val key = store.keyFor("o1-p")
        val b = TenantBallot.cast("o1-p", key, enrollment, beacon, listOf("yes"), sealed = true)
        val d = b.envelope.getJSONObject("data")
        val s = b.sealed!!
        assertEquals(0, d.getJSONArray("choices").length())
        assertEquals(BallotSigMessage.sealedCommitment("o1-p", listOf("yes"), s.salt), d.getString("commitment"))
        assertEquals(s.commitment, d.getString("commitment"))
        assertTrue(verify(key.publicKeyHex, BallotSigMessage.sealed(false, d.getString("submission_nonce"), "o1-p", s.commitment), d.getString("voter_sig")))

        val r = TenantBallot.reveal("o1-p", key, beacon, b.submissionId, s)
        val rd = r.envelope.getJSONObject("data")
        assertEquals(8, r.envelope.getInt("type"))
        assertEquals(b.submissionId, r.submissionId)
        assertEquals(s.salt, rd.getString("salt"))
        assertTrue(verify(key.publicKeyHex, BallotSigMessage.reveal(b.submissionId, "o1-p", listOf("yes"), s.salt), rd.getString("voter_sig")))
    }

    @Test fun sealedChangeRecommitsAndASealedWithdrawalHasNoCommitment() {
        val key = store.keyFor("o1-p")
        val c = TenantBallot.change("o1-p", key, enrollment, beacon, listOf("no"), "22".repeat(32), sealed = true)
        val d = c.envelope.getJSONObject("data")
        assertEquals(0, d.getJSONArray("new_choices").length())
        assertTrue(verify(key.publicKeyHex, BallotSigMessage.sealed(true, d.getString("new_submission_nonce"), "o1-p", c.sealed!!.commitment), d.getString("voter_sig")))
        val w = TenantBallot.change("o1-p", key, enrollment, beacon, emptyList(), "22".repeat(32), sealed = true)
        assertFalse(w.envelope.getJSONObject("data").has("commitment"))
        assertEquals(null, w.sealed)
    }
}
