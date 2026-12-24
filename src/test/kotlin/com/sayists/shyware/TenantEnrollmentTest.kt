package com.sayists.shyware

import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.MessageDigest
import java.util.Date

class TenantEnrollmentTest {
    private val device = DiditDevice("bigglom:u1", "dev-1", "11".repeat(32), "22".repeat(32))

    @Test fun deviceProofMatchesTheEnclavesMac() {
        // Node: createHmac("sha256", secret).update([...].join("\n")), same fields as the enclave checks.
        val proof = TenantEnrollment.deviceProof(device, "aa".repeat(32), "bigglom/recovery/holder", Date(1797897600000))
        assertEquals("2026-12-22T00:00:00.000Z", proof["timestamp"])
        assertEquals("144bf88efeace3cf05cb9863a794f95268b6145d52617840e8563bc7b18ed4bc", proof["mac"])
        assertEquals("22".repeat(32), proof["identity_key"])
    }

    @Test fun hybridDeviceProofCoversThePqKeyHash() {
        // The enclave's own ballotKeyRequestMessage + hmacHex with the pq line.
        val proof = TenantEnrollment.deviceProof(device, "aa".repeat(32), "bigglom/voting/p1", Date(1797897600000), devicePqPubHex = "ab".repeat(1952))
        assertEquals("826f953ac163aced4730c5c3a801ddde8fd29724b95fa1d2b0bbb84976d3a444", proof["mac"])
    }

    @Test fun recoveryScopeIsTheTenantsHolderScope() {
        assertEquals("bigglom/recovery/holder", TenantEnrollment.recoveryScope("bigglom"))
    }

    @Test fun scopeKeysSignWhatTheServerVerifies() {
        val key = TenantEnrollment.newDeviceKey()
        val message = "credential-revoke:bigglom/recovery/holder:1797897600000:${"ab".repeat(16)}".toByteArray()
        val sig = key.sign(message)
        val ok = Ed25519Signer().run {
            init(false, Ed25519PublicKeyParameters(key.publicHex.hexToBytes()!!, 0))
            update(message, 0, message.size)
            verifySignature(sig)
        }
        assertTrue(ok)
        assertEquals(64, key.publicHex.length)
    }

    @Test fun enrollmentSecretCommitsToItsHashAndIsSingleUse() {
        val secrets = EnrollmentSecrets(MemorySecretStore())
        val commitment = secrets.commitment("bigglom:u1")
        assertEquals(commitment, secrets.commitment("bigglom:u1"))
        val hex = secrets.secretHex("bigglom:u1")!!
        assertEquals(MessageDigest.getInstance("SHA-256").digest(hex.hexToBytes()!!).toHex(), commitment)
        secrets.clear("bigglom:u1")
        assertNull(secrets.secretHex("bigglom:u1"))
    }

    @Test fun diditDeviceRoundTripsThroughTheStore() {
        val store = DiditDeviceStore(MemorySecretStore())
        store.save(device, "member")
        assertEquals(device, store.load("member"))
        store.delete("member")
        assertNull(store.load("member"))
        assertNotNull(ScopeAttestation("ih", "00".repeat(64), null).signatureBase64)
    }
}
