package com.sayists.shyware

import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Date
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

class VoterPortTest {
    @Test fun signatureMessagesMatchTheIOSFormat() {
        assertEquals("2|3:yea|3:nay", BallotSigMessage.encodeChoices(listOf("yea", "nay")))
        assertEquals("n1:p1:1|3:yea", String(BallotSigMessage.cast("n1", "p1", listOf("yea"))))
        assertEquals("update:n1:p1:0", String(BallotSigMessage.update("n1", "p1", emptyList())))
    }

    @Test fun perPollKeysPersistAndVerify() {
        val store = MemorySecretStore()
        val keys = VoterKeyStore(store, "user-1")
        assertNull(keys.existing("p1"))
        val key = keys.keyFor("p1")
        assertEquals(key.publicKeyHex, VoterKeyStore(store, "user-1").keyFor("p1").publicKeyHex)
        assertTrue(key.publicKeyHex != keys.keyFor("p2").publicKeyHex)
        assertNull(VoterKeyStore(store, "user-2").existing("p1"))
        val message = BallotSigMessage.cast("n", "p1", listOf("yea"))
        val verifier = Ed25519Signer().apply {
            init(false, Ed25519PublicKeyParameters(key.publicKeyHex.hexToBytes()!!, 0))
            update(message, 0, message.size)
        }
        assertTrue(verifier.verifySignature(key.sign(message)))
        assertEquals(setOf("p1", "p2"), keys.pollIds().toSet())
    }

    @Test fun ownBallotMatchesOnlyTheLiveRecordForThisKey() {
        val pub = "ab".repeat(32)
        val mine = ballotOwnerCommitment(pub, "p1")
        val expected = MessageDigest.getInstance("SHA-256").digest("partition-migration-auth:$pub:p1".toByteArray()).toHex()
        assertEquals(expected, mine)
        val live = LedgerBallot("b2", listOf("nay"), mine, false)
        val votes = listOf(LedgerBallot("b1", listOf("yea"), mine, true), live, LedgerBallot("b3", listOf("yea"), "other", false))
        assertSame(live, VoterClient.ownBallot(votes, pub, "p1"))
        assertNull(VoterClient.ownBallot(votes, pub, "p2"))
    }

    @Test fun enclaveMacAndTimestamp() {
        assertEquals("1970-01-01T00:00:01Z", EnclaveClient.timestamp(Date(1000)))
        val mac = EnclaveClient.mac("00".repeat(32), listOf("a", "b"))
        val expected = javax.crypto.Mac.getInstance("HmacSHA256").run { init(SecretKeySpec(ByteArray(32), "HmacSHA256")); doFinal("a\nb".toByteArray()).toHex() }
        assertEquals(expected, mac)
    }

    /** A gateway built from BouncyCastle opens what the client seals, and the client opens the gateway's reply. */
    @Test fun obliviousHttpRoundTrip() {
        val hpke = org.bouncycastle.crypto.hpke.HPKE(org.bouncycastle.crypto.hpke.HPKE.mode_base, org.bouncycastle.crypto.hpke.HPKE.kem_X25519_SHA256,
            org.bouncycastle.crypto.hpke.HPKE.kdf_HKDF_SHA256, org.bouncycastle.crypto.hpke.HPKE.aead_AES_GCM128)
        val keyPair = hpke.generatePrivateKey()
        val pub = (keyPair.public as X25519PublicKeyParameters).encoded
        val config = byteArrayOf(7, 0x00, 0x20) + pub + byteArrayOf(0x00, 0x04, 0x00, 0x01, 0x00, 0x01)

        val inner = BinaryHttp.request("POST", "attest.example", "/attest", listOf("content-type" to "application/json"), "{\"a\":1}".toByteArray())
        val sealed = ObliviousHttp.seal(inner, config)

        val header = sealed.body.copyOfRange(0, 7)
        assertArrayEquals(byteArrayOf(7, 0x00, 0x20, 0x00, 0x01, 0x00, 0x01), header)
        val enc = sealed.body.copyOfRange(7, 39)
        val gateway = hpke.setupBaseR(enc, keyPair, "message/bhttp request".toByteArray() + byteArrayOf(0) + header)
        assertArrayEquals(inner, gateway.open(ByteArray(0), sealed.body.copyOfRange(39, sealed.body.size)))

        val secret = gateway.export("message/bhttp response".toByteArray(), 16)
        val responseNonce = ByteArray(16).also { SecureRandom().nextBytes(it) }
        val (key, nonce) = ObliviousHttp.responseKeys(secret, enc, responseNonce)
        val reply = byteArrayOf(0x01, 0x40, 0xC8.toByte(), 0x00, 0x02) + "ok".toByteArray()
        val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce)) }
        val opened = sealed.open(responseNonce + cipher.doFinal(reply))
        val response = BinaryHttp.response(opened)
        assertEquals(200, response.status)
        assertEquals("ok", String(response.body))
        assertNotNull(response.headers)
    }
}
