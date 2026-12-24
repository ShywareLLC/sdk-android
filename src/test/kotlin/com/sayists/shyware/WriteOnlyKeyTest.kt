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
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Write-only is the default: no poll key is written to the device unless the
 * manifest opts in (receipts.local_key_persistence); a write-only cast leaves
 * no key that could find the ballot on the public ledger (as iOS's VotingClient.voterKey).
 */
class WriteOnlyKeyTest {
    private fun manifest(persist: Boolean) = Json { ignoreUnknownKeys = true }.decodeFromString<ShyConfig>(
        """{"contract_version": "shyvoting-v1", "receipts": {"match_store": "canonical", "user_access": "gated_recovery", "double_vote_enforcement": "voter_registry_only", "local_key_persistence": $persist}, "app": {"id": "seda-haqq", "name": "Seda Haqq"}, "domains": {}, "api": {"base_url": "https://relay.test", "auth_scheme": "none"},
           "identity": {"provider": "didit"}, "anon_layer": {"sdk_id": "shyware-web-v1", "black_box_required": true, "required_flows": []},
           "signing": {"required": true, "backend": "local_ml_dsa_65"},
           "deployment": {"deployment_tier": "community", "default_posture": "recoverable", "submission_dispatch": "direct",
             "runtime_fallbacks": {"write_only_on_missing_play_integrity": false, "write_only_on_hostile_network": true, "write_only_on_untrusted_device_attestation": false}}}""")

    private fun client(store: SecretStore, writeOnly: Boolean, persist: Boolean = true) = VoterClient(
        manifest(persist),
        OkHttpClient.Builder().addInterceptor { chain ->
            val path = chain.request().url.encodedPath
            val body = when (path) {
                "/health" -> """{"result":{"sync_info":{"latest_block_hash":"${"AB".repeat(32)}","latest_block_height":"7"}}}"""
                "/ballots" -> """{"ballot_id":"${"cd".repeat(32)}","write_only":$writeOnly}"""
                else -> "{}"
            }
            Response.Builder().request(chain.request()).protocol(Protocol.HTTP_1_1).code(200).message("OK")
                .body(body.toResponseBody("application/json".toMediaType())).build()
        }.build(),
        store, "seda-haqq:u1", { null }, null, { DevicePresenceVerdict(false, true, false) }, CoroutineScope(Dispatchers.IO),
        tenant = "seda-haqq", ledger = "community",
    )

    private fun hasKey(store: SecretStore) = VoterKeyStore(store, "seda-haqq:u1").existing("p1") != null

    @Test fun writeOnlyCastForgetsANewKey() = runBlocking {
        val store = MemorySecretStore()
        assertTrue(client(store, writeOnly = true).cast("p1", "yes"))
        assertFalse(hasKey(store))
        assertNull(client(store, writeOnly = true).findMyBallot("p1"))
    }

    @Test fun recoverableCastKeepsItsKey() = runBlocking {
        val store = MemorySecretStore()
        assertFalse(client(store, writeOnly = false).cast("p1", "yes"))
        assertTrue(hasKey(store))
    }

    @Test fun byDefaultNoKeyIsWrittenToTheDevice() = runBlocking {
        val store = MemorySecretStore()
        assertFalse(client(store, writeOnly = false, persist = false).cast("p1", "yes"))
        assertFalse(hasKey(store))
        assertTrue(store.keys().isEmpty())
    }

    @Test fun anEarlierKeyStaysSoARetryIsTheSameVoter() = runBlocking {
        val store = MemorySecretStore()
        val earlier = VoterKeyStore(store, "seda-haqq:u1").keyFor("p1").publicKeyHex
        assertTrue(client(store, writeOnly = true).cast("p1", "yes"))
        assertEquals(earlier, VoterKeyStore(store, "seda-haqq:u1").existing("p1")?.publicKeyHex)
        assertNotNull(earlier)
    }

    // The wipe is the read-cache switch: on keeps keys, off erases them.
    @Test fun turningTheReadCacheOnKeepsThisSessionsKey() = runBlocking {
        val store = MemorySecretStore()
        val c = client(store, writeOnly = false, persist = false)
        assertFalse(c.readCache)
        c.cast("p1", "yes")
        assertFalse(hasKey(store))
        c.setReadCache(true)
        assertTrue(hasKey(store))
        assertTrue(client(store, writeOnly = false, persist = false).readCache)
    }

    @Test fun turningTheReadCacheOffIsTheWipe() = runBlocking {
        val store = MemorySecretStore()
        val c = client(store, writeOnly = false, persist = true)
        assertTrue(c.readCache)
        c.cast("p1", "yes")
        assertTrue(hasKey(store))
        c.setReadCache(false)
        assertFalse(hasKey(store))
        assertTrue(store.keys().none { it.startsWith("voter-key:") })
        val later = client(store, writeOnly = false, persist = true)
        assertFalse(later.readCache)
        later.cast("p2", "no")
        assertTrue(store.keys().none { it.startsWith("voter-key:") })
    }

    @Test fun aWriteOnlyPollIsNeverCached() = runBlocking {
        val store = MemorySecretStore()
        val c = client(store, writeOnly = true, persist = false)
        c.cast("p1", "yes")
        c.setReadCache(true)
        assertFalse(hasKey(store))
    }
}
