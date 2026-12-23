package com.sayists.shyware

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import okio.Buffer
import org.bouncycastle.crypto.params.MLDSAParameters
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters
import org.bouncycastle.crypto.signers.MLDSASigner
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.MessageDigest
import java.util.Base64
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/** Hybrid voter keys: the ML-DSA-65 half, derived as on web and iOS, attested and signed next to the Ed25519 one. */
class HybridVoterKeyTest {
    private fun sha256Hex(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes).toHex()

    private fun verifies(pubHex: String, message: ByteArray, sig: ByteArray) = MLDSASigner().run {
        init(false, MLDSAPublicKeyParameters(MLDSAParameters.ml_dsa_65, pubHex.hexToBytes()!!))
        update(message, 0, message.size)
        verifySignature(sig)
    }

    // The same vector as the web SDK (voterPqHalf over a seed of 32 0x07 bytes).
    @Test fun derivesTheSameKeyAsTheWeb() {
        val pq = VoterPqKey.fromEd25519Seed(ByteArray(32) { 7 })
        assertEquals("78c93c66e7c7ffeaf2febc6d31ea808e477f2470e4ecaf79d97803a6c23ac76d", sha256Hex(pq.publicKeyHex.hexToBytes()!!))
        val message = "n:p:1|3:yes".toByteArray()
        val sig = pq.sign(message)
        assertEquals(3309, sig.size)
        assertTrue(verifies(pq.publicKeyHex, message, sig))
    }

    private val manifest = Json { ignoreUnknownKeys = true }.decodeFromString<ShyConfig>(
        """{"contract_version": "shyvoting-v1", "app": {"id": "seda-haqq", "name": "Seda Haqq"}, "domains": {}, "api": {"base_url": "https://relay.test", "auth_scheme": "none"},
           "identity": {"provider": "didit", "attestation_service_base_url": "https://enclave.test"},
           "anon_layer": {"sdk_id": "shyware-web-v1", "black_box_required": true, "required_flows": []},
           "signing": {"required": true, "backend": "local_ed25519"},
           "deployment": {"deployment_tier": "community", "default_posture": "recoverable", "submission_dispatch": "direct",
             "runtime_fallbacks": {"write_only_on_missing_play_integrity": false, "write_only_on_hostile_network": true, "write_only_on_untrusted_device_attestation": false}}}""")

    @Test fun aCastCarriesBothHalvesAndTheMacCoversThePqKey() = runBlocking {
        val attested = mutableListOf<JSONObject>()
        val store = MemorySecretStore().apply {
            put("device-secret:seda-haqq:u1", """{"device_id":"d1","secret_hex":"${"00".repeat(32)}","identity_key_hex":"${"11".repeat(32)}"}""")
        }
        val client = VoterClient(
            manifest,
            OkHttpClient.Builder().addInterceptor { chain ->
                val req = chain.request()
                val body = req.body?.let { b -> Buffer().also { b.writeTo(it) }.readUtf8() }
                val out = when (req.url.encodedPath) {
                    "/attest" -> { attested.add(JSONObject(body!!)); """{"idv_attestation_sig":"${"aa".repeat(64)}","identity_hash":"${"ee".repeat(32)}","idv_attestation_sig_pq":"UFE="}""" }
                    "/health" -> """{"result":{"sync_info":{"latest_block_hash":"${"AB".repeat(32)}","latest_block_height":"7"}}}"""
                    else -> "{}"
                }
                Response.Builder().request(req).protocol(Protocol.HTTP_1_1).code(200).message("x")
                    .body(out.toResponseBody("application/json".toMediaType())).build()
            }.build(),
            store, "seda-haqq:u1", { null }, null, { DevicePresenceVerdict(false, true, false) }, CoroutineScope(Dispatchers.IO),
            tenant = "seda-haqq", ledger = "community",
        )
        val data = JSONObject(client.buildCast("p1", "yes").first).getJSONObject("data")
        val pqPub = data.getString("voter_pub_key_pq")
        assertEquals(3904, pqPub.length)
        assertEquals("UFE=", data.getString("idv_attestation_sig_pq"))
        val signed = BallotSigMessage.cast(data.getString("submission_nonce"), "p1", listOf("yes"))
        assertTrue(verifies(pqPub, signed, Base64.getDecoder().decode(data.getString("voter_sig_pq"))))
        val a = attested.single()
        assertEquals(pqPub, a.getString("voter_pub_key_pq"))
        val expected = Mac.getInstance("HmacSHA256").run {
            init(SecretKeySpec(ByteArray(32), "HmacSHA256"))
            doFinal(listOf("shyware-ballot-key-request-v1", "seda-haqq:u1", "d1", data.getString("voter_pub_key"), "seda-haqq/voting/p1",
                a.getString("timestamp"), "pq:" + sha256Hex(pqPub.hexToBytes()!!)).joinToString("\n").toByteArray()).toHex()
        }
        assertEquals(expected, a.getString("mac"))
    }
}
