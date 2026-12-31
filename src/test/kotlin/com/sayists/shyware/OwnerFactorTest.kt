package com.sayists.shyware

import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.fail
import org.junit.Test
import java.security.SecureRandom
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/** A software passkey provider with PRF (hmac-secret), as the web suite's softwarePasskeys. */
class SoftwarePasskeys(private val prfAtCreate: Boolean = false) : PasskeyPrf {
    private val creds = mutableMapOf<String, ByteArray>()
    private fun prf(id: String, salt: ByteArray) = Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(creds.getValue(id), "HmacSHA256")) }.doFinal(salt)
    override suspend fun assert(allow: List<String>, salt: ByteArray): Pair<String, ByteArray> {
        val id = allow.firstOrNull { it in creds } ?: throw OwnerFactorException("passkey_cancelled", "none")
        return id to prf(id, salt)
    }
    override suspend fun register(salt: ByteArray): Pair<String, ByteArray?> {
        val id = OwnerFactor.b64url(ByteArray(16).also { SecureRandom().nextBytes(it) })
        creds[id] = ByteArray(32).also { SecureRandom().nextBytes(it) }
        return id to (if (prfAtCreate) prf(id, salt) else null)
    }
}

class OwnerFactorTest {
    private fun bytes(b: Int) = ByteArray(32) { b.toByte() }

    // Vectors from web clients/utilities/ownerFactor.js (node); the same ones iOS checks.
    @Test fun webVectors() {
        assertEquals("66829c32386140c6e579c564762edaf348d10f7514380ec01839d4906462d053", OwnerFactor.salt.toHex())
        assertEquals("9d40abf70a8d1e889b80a0bcf02200194441f83937a704aba33a82ceaf8c1ed7", OwnerFactor.ownerKey(bytes(0x33), bytes(0x22)).toHex())
        val ctx = OwnerFactor.Context("keybox", "aa".repeat(32), "AQIDBAUGBwgJCgsMDQ4PEA")
        val web = "REREREREREREREREPjESasB3cXOHbsLJz72S03tn8zo72vdwzuMamLHCTKW5tNrARB9kUEzAzGYqelZe"
        assertArrayEquals(bytes(0x22), OwnerFactor.unwrap(bytes(0x11), ctx, web))
        assertArrayEquals(bytes(0x22), OwnerFactor.unwrap(bytes(0x11), ctx, OwnerFactor.wrap(bytes(0x11), ctx, bytes(0x22))))
        assertThrows(OwnerFactorException::class.java) { OwnerFactor.unwrap(bytes(0x12), ctx, web) }
        assertThrows(OwnerFactorException::class.java) { OwnerFactor.unwrap(bytes(0x11), ctx.copy(cred = "other"), web) }
    }

    @Test fun firstDeviceMakesFOthersOpenItAndAnAddedPasskeyToo() = runTest {
        val google = SoftwarePasskeys(); val icloud = SoftwarePasskeys(prfAtCreate = true)
        val wraps = mutableListOf<OwnerFactor.Wrap>()
        val add: suspend (OwnerFactor.Wrap) -> Unit = { w -> if (wraps.none { it.cred == w.cred }) wraps += w }
        val person = "bb".repeat(32)
        val f = PasskeyFactor(google).unlock("keybox", person, emptyList(), add)
        assertEquals(1, wraps.size)
        assertArrayEquals(f, PasskeyFactor(google).unlock("keybox", person, wraps.toList(), add)) // another phone, synced passkeys
        val both = PasskeyFactor(object : PasskeyPrf {
            override suspend fun assert(allow: List<String>, salt: ByteArray) = runCatching { google.assert(allow, salt) }.getOrElse { icloud.assert(allow, salt) }
            override suspend fun register(salt: ByteArray) = icloud.register(salt)
        })
        both.unlock("keybox", person, wraps.toList(), add)
        both.addPasskey()
        assertEquals(2, wraps.size)
        assertArrayEquals(f, PasskeyFactor(icloud).unlock("keybox", person, wraps.toList(), null))
        try { PasskeyFactor(google).unlock("keybox", "cc".repeat(32), wraps.toList(), null); fail("opened") }
        catch (e: OwnerFactorException) { assertEquals("factor_unopenable", e.code) }
    }
}
