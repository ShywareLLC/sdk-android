package com.sayists.shyware

import kotlinx.coroutines.test.runTest
import okhttp3.Interceptor
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class BallotWalletTest {
    private val poll = "c0ffee00-0000-4000-8000-000000000001"

    /** A fake tenant server: /records/<poll> answers the ledger's records as a JSON string, as twoListRoutes relays them. */
    private fun wallet(store: SecretStore, votes: () -> JSONArray, paths: MutableList<String> = mutableListOf()): BallotWallet {
        val http = OkHttpClient.Builder().addInterceptor(Interceptor { chain ->
            val req = chain.request()
            paths += req.url.encodedPath
            val body = if (req.url.encodedPath.endsWith("/records/$poll"))
                JSONObject().put("records", JSONObject().put("votes", votes()).put("voters", JSONArray()).toString()).toString() else "{}"
            Response.Builder().request(req).protocol(Protocol.HTTP_1_1).code(if (body == "{}") 404 else 200).message("x")
                .body(body.toResponseBody("application/json".toMediaType())).build()
        }).build()
        return BallotWallet("vau-money", "https://vau.test", "https://gate.test", store, http, { emptyMap() }, { "id" })
    }

    @Test
    fun ownBallotIsTheLiveBallotOfThisPollsKey() = runTest {
        val store = MemorySecretStore()
        lateinit var w: BallotWallet
        val votes = { JSONArray()
            .put(JSONObject().put("ballot_id", "a".repeat(64)).put("voter_pub_key_hash", ballotOwnerCommitment(w.key(poll).publicKeyHex, poll)).put("superseded", true))
            .put(JSONObject().put("ballot_id", "b".repeat(64)).put("voter_pub_key_hash", ballotOwnerCommitment(w.key(poll).publicKeyHex, poll)).put("commitment", "c".repeat(64)))
            .put(JSONObject().put("ballot_id", "d".repeat(64)).put("voter_pub_key_hash", "e".repeat(64))) }
        val paths = mutableListOf<String>()
        w = wallet(store, votes, paths)
        assertEquals("b".repeat(64), w.ownBallot(poll)?.optString("ballot_id"))
        assertTrue(w.released(poll, "d".repeat(64), 1000))
        assertFalse(w.released(poll, "a".repeat(64), 1), "a superseded ballot is not live")
        assertTrue(paths.all { it.startsWith("/api/ledger/voting/") })
    }

    @Test
    fun anotherPollsKeyOwnsNothingAndKeysAreStablePerPoll() = runTest {
        val store = MemorySecretStore()
        val w = wallet(store, { JSONArray().put(JSONObject().put("ballot_id", "b".repeat(64)).put("voter_pub_key_hash", "e".repeat(64))) })
        assertNull(w.ownBallot(poll))
        assertEquals(w.key(poll).publicKeyHex, w.key(poll).publicKeyHex)
        assertTrue(w.key(poll).publicKeyHex != w.key("other-poll").publicKeyHex)
        assertFalse(w.didit.verified)
    }

    private fun assertFalse(value: Boolean, message: String) = org.junit.Assert.assertFalse(message, value)
}
