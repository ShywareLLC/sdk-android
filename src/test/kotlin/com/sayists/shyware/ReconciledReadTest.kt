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
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Base64

/** Without a kept key, findMyBallot asks the RA for the ballot id and reads the choice from the public records. */
class ReconciledReadTest {
    private val manifest = Json { ignoreUnknownKeys = true }.decodeFromString<ShyConfig>(
        """{"contract_version": "shyvoting-v1", "app": {"id": "seda-haqq", "name": "Seda Haqq"}, "domains": {}, "api": {"base_url": "https://relay.test", "auth_scheme": "none"},
           "identity": {"provider": "didit", "attestation_service_base_url": "https://enclave.test"},
           "anon_layer": {"sdk_id": "shyware-web-v1", "black_box_required": true, "required_flows": []},
           "signing": {"required": true, "backend": "local_ed25519"},
           "deployment": {"deployment_tier": "community", "default_posture": "recoverable", "submission_dispatch": "direct",
             "runtime_fallbacks": {"write_only_on_missing_play_integrity": false, "write_only_on_hostile_network": true, "write_only_on_untrusted_device_attestation": false}}}""")

    private val attested = mutableListOf<JSONObject>()
    private val reads = mutableListOf<JSONObject>()

    private fun client(store: SecretStore, raAnswer: String?) = VoterClient(
        manifest,
        OkHttpClient.Builder().addInterceptor { chain ->
            val req = chain.request()
            val body = req.body?.let { b -> Buffer().also { b.writeTo(it) }.readUtf8() }
            val (code, out) = when (req.url.host to req.url.encodedPath) {
                "enclave.test" to "/attest" -> { attested.add(JSONObject(body!!)); 200 to """{"idv_attestation_sig":"${"aa".repeat(64)}","identity_hash":"${"ee".repeat(32)}"}""" }
                "relay.test" to "/recovery/target" -> { reads.add(JSONObject(body!!)); if (raAnswer == null) 404 to """{"error":"no vote of yours in this poll"}""" else 200 to """{"submission_id":"$raAnswer"}""" }
                "relay.test" to "/polls/p1/votes" -> 200 to """{"votes":[{"ballot_id":"b1","choices":["no"],"voter_pub_key_hash":"x","superseded":true},{"ballot_id":"b2","choices":["yes"],"voter_pub_key_hash":"y","superseded":false}]}"""
                else -> 200 to "{}"
            }
            Response.Builder().request(req).protocol(Protocol.HTTP_1_1).code(code).message("x")
                .body(out.toResponseBody("application/json".toMediaType())).build()
        }.build(),
        store, "seda-haqq:u1", { null }, null, { DevicePresenceVerdict(false, true, false) }, CoroutineScope(Dispatchers.IO),
        tenant = "seda-haqq", ledger = "community",
    )

    private fun enrolled() = MemorySecretStore().apply {
        put("device-secret:seda-haqq:u1", """{"device_id":"d1","secret_hex":"${"00".repeat(32)}","identity_key_hex":"${"11".repeat(32)}"}""")
    }

    @Test fun findsTheBallotThroughTheRAWithoutKeepingAKey() = runBlocking {
        val store = enrolled()
        val mine = client(store, "b2").findMyBallot("p1")
        assertEquals("b2", mine?.ballotId)
        assertEquals(listOf("yes"), mine?.choices)
        // The enclave enrolled a fresh key for the tenant's full scope on the named ledger.
        assertEquals("seda-haqq/voting/p1", attested.single().getString("poll_id"))
        assertEquals("community", attested.single().getString("ledger"))
        // The device proved the key: its signature over the read message verifies.
        val read = reads.single()
        val message = VoterClient.reconcileReadMessage("seda-haqq/voting/p1", "ee".repeat(32), read.getLong("timestamp"))
        val ok = Ed25519Signer().run {
            init(false, Ed25519PublicKeyParameters(read.getString("voter_pub_key").hexToBytes()!!, 0))
            update(message, 0, message.size)
            verifySignature(Base64.getDecoder().decode(read.getString("device_sig")))
        }
        assertTrue(ok)
        // Nothing but the device credential is stored: no key that finds the ballot.
        assertEquals(setOf("device-secret:seda-haqq:u1"), store.keys())
    }

    @Test fun noLiveBallotIsNull() = runBlocking {
        assertNull(client(enrolled(), null).findMyBallot("p1"))
        assertNull(client(enrolled(), "b1").findMyBallot("p1")) // the RA's id is superseded on the ledger
    }
}
