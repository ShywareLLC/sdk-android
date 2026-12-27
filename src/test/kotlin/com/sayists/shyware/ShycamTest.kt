package com.sayists.shyware

import org.bouncycastle.crypto.params.MLDSAParameters
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters
import org.bouncycastle.crypto.signers.MLDSASigner
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.MessageDigest
import java.util.Base64

class ShycamTest {
    private fun h32(s: String) = MessageDigest.getInstance("SHA-256").digest(s.toByteArray()).toHex()

    // Pinned in core domain/state/shycam/vector_test.go and the web SDK's test/shycam.test.mjs.
    @Test fun sharedVectors() {
        assertEquals("088d3db8feee649c71275480c86b44f12eb4a34d8a5564135b32cc6613c851c1",
            ShycamCrypto.segmentRoot(listOf("seg0", "seg1", "seg2").map(::h32)))
        assertEquals("75dac427d187ea2de7e7cebdf7c0ebf3f3d7b03cfc010db9ecf00035bf39d9c2",
            ShycamCrypto.recordHash(ShycamCrypto.Record("live", h32("stream-1"), 1, h32("p"), h32("r"), 3, 2, 1000, 7000, true)))
        assertEquals("817cb9058e59eae123bf8a8e04b468d395bd2d0fa4c3704d5e6726534d2aca25",
            ShycamCrypto.recordHash(ShycamCrypto.Record("live", h32("stream-1"), 0, "", h32("r"), 0, 1, 0, 0)))
        assertEquals("shycam-append-v1:chain-x:pass:ce8145c71e72fbed1258eeab0be981cd99875a0f1bb152e788656f3b4c142564",
            String(ShycamCrypto.appendMessage("chain-x", "pass", """{"channel_id":"live","seq":0}""")))
        assertEquals(h32("seg0"), ShycamCrypto.segmentHash("seg0".toByteArray()))
    }

    private fun verify(pubHex: String, sig: ByteArray, msg: ByteArray) = MLDSASigner().run {
        init(false, MLDSAPublicKeyParameters(MLDSAParameters.ml_dsa_65, pubHex.hexToBytes()))
        update(msg, 0, msg.size)
        verifySignature(sig)
    }

    @Test fun chainVerifiesAndCatchesCutsAndSwaps() {
        val key = VoterKey.random()
        val streamId = h32("s1")
        val signer = ShycamCrypto.RecordSigner("chain-x", "pass", "live", streamId, key)
        val segs = (0 until 7).map { h32("segment $it") }
        val a = signer.next(segs.subList(0, 4), 0, 24_000)
        val b = signer.next(segs.subList(4, 7), 24_000, 42_000, final = true)

        val d0 = a.tx.getJSONObject("data")
        assertEquals(key.publicKeyHex, d0.getString("key"))
        assertFalse(b.tx.getJSONObject("data").has("key"))
        assertEquals(a.hash, b.tx.getJSONObject("data").getString("prev"))
        // The signature covers exactly the data that's sent.
        assertTrue(verify(key.publicKeyHex, Base64.getDecoder().decode(a.tx.getString("signature")), ShycamCrypto.appendMessage("chain-x", "pass", a.dataJson)))
        assertTrue(a.txJson.endsWith(""""data":${a.dataJson}}"""))

        val records = listOf(
            ShycamCrypto.Record("live", streamId, 0, "", d0.getString("root"), 0, 4, 0, 24_000, false, a.hash),
            ShycamCrypto.Record("live", streamId, 1, a.hash, b.tx.getJSONObject("data").getString("root"), 4, 3, 24_000, 42_000, true, b.hash),
        )
        val ok = ShycamCrypto.verifyRecords(records)
        assertTrue(ok.ok); assertEquals(7L, ok.segments); assertTrue(ok.final)
        assertFalse(ShycamCrypto.verifyRecords(listOf(records[0], records[1].copy(prev = h32("x")))).ok)
        assertFalse(ShycamCrypto.verifyRecords(listOf(records[1])).ok)

        assertEquals(2, ShycamCrypto.verifySegments(records, segs).checked)
        val swapped = segs.toMutableList().also { val t = it[5]; it[5] = it[6]; it[6] = t }
        assertEquals(1L, ShycamCrypto.verifySegments(records, swapped).mismatch)
        assertEquals(0L, ShycamCrypto.verifySegments(records, segs.subList(0, 3) + segs.subList(4, 7)).mismatch)

        runCatching { signer.next(listOf(segs[0]), 42_000, 43_000) }.also { assertTrue(it.isFailure) }
        val upload = ShycamCrypto.RecordSigner("chain-x", "pass", "live", h32("u"), key, kind = "upload")
        assertTrue(runCatching { upload.next(listOf(segs[0]), 0, 1) }.isFailure)
    }

    @Test fun anUploadSignedAtRegistrationIsTheRecordTheLedgerHeadWouldGive() {
        val key = VoterKey.random()
        val segs = (0 until 3).map { h32("p$it") }
        val early = ShycamCrypto.RecordSigner("chain-x", "pass", "originals", h32("s"), key, kind = "upload").next(segs, 5, 5, final = true)
        val later = ShycamCrypto.RecordSigner("chain-x", "pass", "originals", h32("s"), key, kind = "upload", head = ShycamCrypto.Head(0, "", 0, 0, false, "upload")).next(segs, 5, 5, final = true)
        assertEquals(later.dataJson, early.dataJson)
        assertEquals(later.hash, early.hash)
        assertTrue(early.txJson.startsWith("{\"type\":3,") && early.txJson.endsWith(early.dataJson + "}"))
    }

    @Test fun registrationBindsTheStreamKey() {
        val key = VoterKey.random()
        val env = ShycamCrypto.registration("pass", "live", key, ScopeAttestation(h32("id"), "ab", null), TenantBallot.Beacon(h32("block"), 7), "live",
            nonceHex = h32("nonce"))
        val data = env.envelope.getJSONObject("data")
        val payload = JSONObject(data.getString("payload_json"))
        assertEquals(setOf("stream_key", "kind"), payload.keys().asSequence().toSet())
        assertEquals(MessageDigest.getInstance("SHA-256").digest(key.publicKeyHex.hexToBytes()).toHex(), payload.getString("stream_key"))
        assertEquals(TenantBallot.submissionId(h32("block"), h32("nonce")), env.submissionId)
        assertTrue(verify(key.publicKeyHex, Base64.getDecoder().decode(data.getString("device_sig")),
            MessengerCrypto.deviceMessage("submit", h32("nonce"), "pass/cam/live", data.getString("payload_json")).toByteArray()))
    }

    @Test fun aStreamKeyComesFromTheSharedCamKeysAndIsKeptOnlyWithTheReadCache() {
        val store = MemorySecretStore()
        val keys = ScopeKeys(store, "u", "cam")
        val k = keys.keyFor("live/${h32("s")}")
        assertEquals(k.publicKeyHex, keys.existing("live/${h32("s")}")!!.publicKeyHex)
        assertTrue(store.keys().none { it.startsWith("scope-key:") })
    }
}
