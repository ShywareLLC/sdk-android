package com.sayists.shyware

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
        val proof = TenantEnrollment.deviceProof(device, "aa".repeat(1952), "bigglom/recovery/holder", Date(1797897600000))
        assertEquals("2026-12-22T00:00:00.000Z", proof["timestamp"])
        assertEquals("cd8c23adf47a760c7063133fb50362f0d2f3e076edb4ee65b99eae0e0da8fd9a", proof["mac"])
        assertEquals("22".repeat(32), proof["identity_key"])
    }


    @Test fun recoveryScopeIsTheTenantsHolderScope() {
        assertEquals("bigglom/recovery/holder", TenantEnrollment.recoveryScope("bigglom"))
    }

    @Test fun scopeKeysSignWhatTheServerVerifies() {
        val key = TenantEnrollment.newDeviceKey()
        val message = "credential-revoke:bigglom/recovery/holder:1797897600000:${"ab".repeat(16)}".toByteArray()
        val sig = key.sign(message)
        assertTrue(mldsaVerifies(key.publicHex, message, sig))
        assertEquals(3904, key.publicHex.length)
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
